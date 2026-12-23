package httpapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/config"
	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"github.com/zaynlee-Z/alert-relay/internal/router"
	"github.com/zaynlee-Z/alert-relay/internal/store"
)

type Server struct {
	cfg         *config.RuntimeConfig
	current     atomic.Pointer[config.RuntimeConfig]
	st          *store.Store
	limiter     *policy.RateLimiter
	wake        func(string)
	mux         *http.ServeMux
	mu          sync.Mutex
	replayMu    sync.Mutex
	replays     map[string]time.Time
	ingress     map[string]int64
	breakerOpen func(string) bool
}

func (s *Server) SetBreakerProbe(fn func(string) bool) { s.breakerOpen = fn }
func (s *Server) SetConfig(cfg *config.RuntimeConfig)  { s.current.Store(cfg); s.cfg = cfg }
func (s *Server) currentCfg() *config.RuntimeConfig {
	if cfg := s.current.Load(); cfg != nil {
		return cfg
	}
	return s.cfg
}

func NewServer(cfg *config.RuntimeConfig, st *store.Store, args ...interface{}) *Server {
	var limiter *policy.RateLimiter
	var wake func(string)
	for _, arg := range args {
		switch v := arg.(type) {
		case *policy.RateLimiter:
			limiter = v
		case func(string):
			wake = v
		}
	}
	if limiter == nil {
		limiter = policy.NewRateLimiter()
	}
	s := &Server{cfg: cfg, st: st, limiter: limiter, wake: wake, ingress: map[string]int64{}, replays: map[string]time.Time{}}
	s.current.Store(cfg)
	s.routes()
	return s
}
func New(cfg *config.RuntimeConfig, st *store.Store, args ...interface{}) *Server {
	return NewServer(cfg, st, args...)
}
func NewHTTPServer(cfg *config.RuntimeConfig, st *store.Store, args ...interface{}) *Server {
	return NewServer(cfg, st, args...)
}
func (s *Server) routes() {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", s.health)
	m.HandleFunc("GET /metrics", s.metrics)
	m.HandleFunc("POST /v1/notify", s.notify)
	m.HandleFunc("POST /v1/notify/{route}", s.notify)
	m.HandleFunc("OPTIONS /v1/notify", s.options)
	m.HandleFunc("OPTIONS /v1/notify/{route}", s.options)
	s.mux = m
}
func (s *Server) Handler() http.Handler                            { return s.mux }
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if s.st.Ping(r.Context()) == nil {
		writeJSON(w, 200, map[string]string{"status": "ok", "db": "ok"})
	} else {
		writeJSON(w, 503, map[string]string{"status": "degraded", "db": "error"})
	}
}
func (s *Server) options(w http.ResponseWriter, r *http.Request) {
	if !s.cors(w, r) {
		http.Error(w, "forbidden", 403)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) cors(w http.ResponseWriter, r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	cfg := s.currentCfg()
	if cfg == nil || len(cfg.Server.CORSOrigins) == 0 {
		return false
	}
	for _, v := range cfg.Server.CORSOrigins {
		if v == o || v == "*" {
			if v == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", o)
			}
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-API-Key, Content-Type, Idempotency-Key, X-Timestamp, X-Signature-256")
			return true
		}
	}
	return false
}
func (s *Server) sourceFor(r *http.Request) (*config.SourceConfig, bool) {
	cfg := s.currentCfg()
	tok := r.Header.Get("X-API-Key")
	if tok == "" {
		a := r.Header.Get("Authorization")
		if strings.HasPrefix(strings.ToLower(a), "bearer ") {
			tok = strings.TrimSpace(a[7:])
		}
	}
	if tok == "" {
		return nil, false
	}
	got := arc.ConstantTimeTokenHash(tok)
	for i := range cfg.Sources {
		src := &cfg.Sources[i]
		if (src.HasTokenHash || src.TokenHash != [32]byte{}) && subtle.ConstantTimeCompare(got[:], src.TokenHash[:]) == 1 {
			return src, true
		}
	}
	return nil, false
}
func (s *Server) notify(w http.ResponseWriter, r *http.Request) {
	cfg := s.currentCfg()
	if !s.cors(w, r) {
		s.count("http", "403")
		http.Error(w, "forbidden", 403)
		return
	}
	src, ok := s.sourceFor(r)
	if !ok {
		s.count("http", "401")
		http.Error(w, "unauthorized", 401)
		return
	}
	route := r.PathValue("route")
	if route == "" {
		route = src.DefaultRoute
	}
	if route == "" {
		route = "default"
	}
	allowed := len(src.AllowedRoutes) == 0
	for _, x := range src.AllowedRoutes {
		if x == route {
			allowed = true
		}
	}
	if !allowed {
		s.count("http", "403")
		http.Error(w, "forbidden", 403)
		return
	}
	max := cfg.Server.MaxBodyBytes
	if max <= 0 {
		max = 32768
	}
	r.Body = http.MaxBytesReader(w, r.Body, max)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		s.count("http", "413")
		http.Error(w, "request too large", 413)
		return
	}
	if len(src.HMACSecret) > 0 && !arc.VerifyHMACSHA256(src.HMACSecret, []byte(r.Header.Get("X-Timestamp")), raw, r.Header.Get("X-Signature-256"), time.Now(), 5*time.Minute) {
		s.count("http", "401")
		http.Error(w, "invalid signature", 401)
		return
	}
	if len(src.HMACSecret) > 0 {
		key := src.Name + "|" + r.Header.Get("X-Timestamp") + "|" + strings.ToLower(r.Header.Get("X-Signature-256"))
		now := time.Now()
		s.replayMu.Lock()
		for k, exp := range s.replays {
			if !now.Before(exp) {
				delete(s.replays, k)
			}
		}
		if _, exists := s.replays[key]; exists {
			s.replayMu.Unlock()
			s.count("http", "401")
			http.Error(w, "replayed request", 401)
			return
		}
		if len(s.replays) >= 10000 {
			for k := range s.replays {
				delete(s.replays, k)
				if len(s.replays) < 9000 {
					break
				}
			}
		}
		s.replays[key] = now.Add(5 * time.Minute)
		s.replayMu.Unlock()
	}
	var p model.Payload
	var dedup string
	ct := strings.ToLower(strings.Split(r.Header.Get("Content-Type"), ";")[0])
	if ct == "" && strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
		ct = "application/json"
	}
	switch ct {
	case "application/json", "":
		p, dedup, err = router.NormalizeGenericJSON(raw, cfg.Routes[route].FieldMap)
	case "application/x-www-form-urlencoded":
		var vals url.Values
		vals, err = mapForm(raw)
		if err == nil {
			p, dedup, err = router.NormalizeForm(vals)
		}
	case "text/plain":
		p, err = router.NormalizePlainText(raw, r.Header.Get("X-Alert-Title"))
	default:
		err = fmt.Errorf("unsupported content type")
	}
	if err != nil {
		s.count("http", "400")
		http.Error(w, err.Error(), 400)
		return
	}
	if p.Source == "" {
		p.Source = src.Name
	}
	if p.Host == "" {
		p.Host = src.Name
	}
	chs, err := router.Resolve(cfg, route, p.Severity)
	if err != nil || len(chs) == 0 {
		s.count("http", "400")
		http.Error(w, "no channels matched", 400)
		return
	}
	burst, per := src.RateLimit.Burst, float64(src.RateLimit.PerMinute)
	if burst > 0 && per > 0 {
		if good, retry := s.limiter.Allow(src.Name, burst, per); !good {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retry.Seconds()+.5)))
			s.count("http", "429")
			http.Error(w, "rate limited", 429)
			return
		}
	}
	fp := policy.Fingerprint(src.Name, route, p.Severity, p.Title, p.Body)
	if dedup != "" {
		h := sha256.Sum256([]byte("alert-relay:dedup:v1:" + src.Name + "|" + route + "|" + dedup))
		fp = h[:]
	}
	idem := r.Header.Get("Idempotency-Key")
	if len(idem) > 128 {
		idem = idem[:128]
	}
	payloadJSON, _ := json.Marshal(p)
	res, err := s.st.Enqueue(r.Context(), store.EnqueueInput{Source: src.Name, Route: route, Severity: p.Severity, Fingerprint: fp, Payload: p, PayloadJSON: payloadJSON, ExpiresAt: time.Now().Add(cfg.Storage.EventTTL), IdempotencyKey: idem, DedupWindow: src.DedupWindow, Channels: chs})
	if err != nil {
		status := 500
		if err == store.ErrStorageFull {
			status = 503
		} else if err == store.ErrIdempotencyConflict {
			status = 409
		}
		s.count("http", fmt.Sprint(status))
		http.Error(w, err.Error(), status)
		return
	}
	s.count("http", "202")
	if s.wake != nil {
		for _, ch := range chs {
			s.wake(ch)
		}
	}
	writeJSON(w, 202, map[string]any{"event_id": res.EventID, "route": route, "channels": chs, "status": res.Status})
}
func mapForm(raw []byte) (url.Values, error) { return url.ParseQuery(string(raw)) }
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) count(proto, status string) {
	s.mu.Lock()
	s.ingress[proto+":"+status]++
	s.mu.Unlock()
}
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Stats(r.Context())
	if err != nil {
		http.Error(w, "metrics unavailable", 500)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "alert_relay_db_bytes %d\n", st.DBBytes)
	for ch, m := range st.ByChannel {
		for state, n := range m {
			fmt.Fprintf(w, "alert_relay_queue_depth{channel=%q,state=%q} %d\n", ch, state, n)
		}
	}
	for ch, m := range st.ByChannel {
		for _, outcome := range []string{"succeeded", "dead"} {
			fmt.Fprintf(w, "alert_relay_delivery_total{channel=%q,outcome=%q} %d\n", ch, outcome, m[model.DeliveryState(outcome)])
		}
		open := 0
		if s.breakerOpen != nil && s.breakerOpen(ch) {
			open = 1
		}
		fmt.Fprintf(w, "alert_relay_breaker_open{channel=%q} %d\n", ch, open)
	}
	for ch := range s.currentCfg().Channels {
		if _, ok := st.ByChannel[ch]; !ok {
			fmt.Fprintf(w, "alert_relay_delivery_total{channel=%q,outcome=\"succeeded\"} 0\n", ch)
			fmt.Fprintf(w, "alert_relay_delivery_total{channel=%q,outcome=\"dead\"} 0\n", ch)
			open := 0
			if s.breakerOpen != nil && s.breakerOpen(ch) {
				open = 1
			}
			fmt.Fprintf(w, "alert_relay_breaker_open{channel=%q} %d\n", ch, open)
		}
	}
	s.mu.Lock()
	for k, n := range s.ingress {
		parts := strings.SplitN(k, ":", 2)
		fmt.Fprintf(w, "alert_relay_ingress_total{protocol=%q,status=%q} %d\n", parts[0], parts[1], n)
	}
	s.mu.Unlock()
}

// TLSConfig returns a certificate-reloading TLS configuration. The callback reads files on each handshake.
func DynamicTLSConfig(c config.TLSConfig) (*tls.Config, error) { return TLSConfig(c) }

func TLSConfig(c config.TLSConfig) (*tls.Config, error) {
	if !c.Enabled {
		return nil, nil
	}
	if _, e := os.Stat(c.CertFile); e != nil {
		return nil, e
	}
	if _, e := os.Stat(c.KeyFile); e != nil {
		return nil, e
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		x, e := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		return &x, e
	}}, nil
}
func (s *Server) ListenAndServe() error {
	cfg := s.currentCfg()
	addr := cfg.Server.HTTPListen
	if cfg.Server.TLS.Enabled {
		tc, e := TLSConfig(cfg.Server.TLS)
		if e != nil {
			return e
		}
		srv := &http.Server{Addr: addr, Handler: s, TLSConfig: tc}
		return srv.ListenAndServeTLS("", "")
	}
	return http.ListenAndServe(addr, s)
}
func ReloadOnSIGHUP(fn func() error) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			_ = fn()
		}
	}()
}

var _ atomic.Int64
