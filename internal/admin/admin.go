// Package admin exposes the local-only administrative HTTP API.
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/router"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"github.com/zaynlee-Z/alert-relay/internal/worker"
)

type Server struct {
	cfg     *config.RuntimeConfig
	current atomic.Pointer[config.RuntimeConfig]
	store   *store.Store
	pool    *worker.Pool
	wake    func(string)
	version string
	started time.Time
	mux     *http.ServeMux
	server  *http.Server
	ln      net.Listener
	path    string
	done    chan struct{}
	mu      sync.Mutex
}

type testRequest struct {
	Channel     string `json:"channel"`
	Route       string `json:"route"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	Severity    string `json:"severity"`
	Host        string `json:"host"`
	Source      string `json:"source"`
	ActionURL   string `json:"action_url"`
	ActionLabel string `json:"action_label"`
}

// NewServer constructs an admin server. Optional arguments may include a
// wake callback and a version string.
func NewServer(cfg *config.RuntimeConfig, st *store.Store, pool *worker.Pool, args ...interface{}) *Server {
	s := &Server{cfg: cfg, store: st, pool: pool, started: time.Now()}
	s.current.Store(cfg)
	for _, arg := range args {
		switch v := arg.(type) {
		case func(string):
			s.wake = v
		case string:
			s.version = v
		}
	}
	s.path = cfg.Server.AdminSocket
	if s.path == "" {
		s.path = "/data/admin.sock"
	}
	s.routes()
	return s
}

func (s *Server) SetConfig(cfg *config.RuntimeConfig) { s.current.Store(cfg); s.cfg = cfg }
func (s *Server) currentCfg() *config.RuntimeConfig {
	if cfg := s.current.Load(); cfg != nil {
		return cfg
	}
	return s.cfg
}

func New(cfg *config.RuntimeConfig, st *store.Store, pool *worker.Pool, args ...interface{}) *Server {
	return NewServer(cfg, st, pool, args...)
}

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	m := http.NewServeMux()
	m.HandleFunc("GET /admin/v1/status", s.status)
	m.HandleFunc("GET /admin/v1/queue", s.queue)
	m.HandleFunc("GET /admin/v1/events/{event_id}", s.event)
	m.HandleFunc("POST /admin/v1/queue/{delivery_id}/retry", s.retry)
	m.HandleFunc("POST /admin/v1/events/{event_id}/replay", s.replay)
	m.HandleFunc("POST /admin/v1/queue/purge", s.purge)
	m.HandleFunc("POST /admin/v1/test", s.test)
	s.mux = m
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return nil
	}
	if err := prepareSocket(s.path); err != nil {
		return err
	}
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		return err
	}
	if err = os.Chmod(s.path, 0600); err != nil {
		_ = ln.Close()
		return err
	}
	s.ln = ln
	srv := &http.Server{Handler: s}
	s.server = srv
	s.done = make(chan struct{})
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (s *Server) ListenAndServe() error {
	if err := s.Start(); err != nil {
		return err
	}
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done == nil {
		return nil
	}
	<-done
	return nil
}

func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	s.ln = l
	srv := &http.Server{Handler: s}
	s.server = srv
	s.mu.Unlock()
	return srv.Serve(l)
}

func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	server, ln, path := s.server, s.ln, s.path
	s.server, s.ln = nil, nil
	if s.done != nil {
		close(s.done)
		s.done = nil
	}
	s.mu.Unlock()
	var err error
	if server != nil {
		err = server.Shutdown(ctx)
	} else if ln != nil {
		err = ln.Close()
	}
	if path != "" {
		_ = os.Remove(path)
	}
	return err
}

func prepareSocket(path string) error {
	if path == "" {
		return errors.New("admin socket path required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(path), 0700)
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("admin socket path is a symlink: %s", path)
		}
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("admin socket path exists and is not a socket: %s", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

type deliveryView struct {
	DeliveryID int64               `json:"delivery_id"`
	EventID    string              `json:"event_id"`
	Channel    string              `json:"channel"`
	State      model.DeliveryState `json:"state"`
	Attempt    int                 `json:"attempt"`
	Next       time.Time           `json:"next_attempt_at"`
	LeaseUntil time.Time           `json:"lease_until,omitempty"`
	LastCode   int                 `json:"last_code,omitempty"`
	LastError  string              `json:"last_error,omitempty"`
	CreatedAt  time.Time           `json:"created_at"`
	SentAt     time.Time           `json:"sent_at,omitempty"`
}

func redactDelivery(d model.Delivery) deliveryView {
	return deliveryView{DeliveryID: d.DeliveryID, EventID: d.EventID, Channel: d.Channel, State: d.State, Attempt: d.Attempt, Next: d.NextAttemptAt, LeaseUntil: d.LeaseUntil, LastCode: d.LastCode, LastError: model.RedactText(d.LastError), CreatedAt: d.CreatedAt, SentAt: d.SentAt}
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	st, err := s.store.Stats(r.Context())
	if err != nil {
		write(w, 500, map[string]string{"error": err.Error()})
		return
	}
	breakers := map[string]string{}
	if s.pool != nil {
		for k, v := range s.pool.BreakerSnapshot() {
			breakers[k] = string(v)
		}
	}
	write(w, 200, map[string]any{"stats": st, "breakers": breakers, "config": s.currentCfg().RedactedSummary(), "version": s.version, "uptime_seconds": time.Since(s.started).Seconds()})
}

func (s *Server) queue(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.DeliveryFilter{Channel: q.Get("channel")}
	if id, err := strconv.ParseInt(q.Get("delivery_id"), 10, 64); err == nil && id > 0 {
		f.DeliveryID = id
	}
	if state := q.Get("state"); state != "" {
		f.States = []model.DeliveryState{model.DeliveryState(state)}
	}
	f.Limit = 100
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		if n > 1000 {
			n = 1000
		}
		f.Limit = n
	}
	ds, err := s.store.ListDeliveries(r.Context(), f)
	if err != nil {
		write(w, 500, map[string]string{"error": err.Error()})
		return
	}
	out := make([]deliveryView, 0, len(ds))
	for _, d := range ds {
		out = append(out, redactDelivery(d))
	}
	write(w, 200, out)
}

func (s *Server) event(w http.ResponseWriter, r *http.Request) {
	include := strings.EqualFold(r.URL.Query().Get("include_body"), "true")
	ev, ds, err := s.store.GetEventWithDeliveries(r.Context(), r.PathValue("event_id"), include)
	if err != nil {
		statusError(w, err)
		return
	}
	out := map[string]any{"event_id": ev.EventID, "source": ev.Source, "route": ev.Route, "severity": ev.Severity, "received_at": ev.ReceivedAt, "expires_at": ev.ExpiresAt, "deliveries": redactDeliveries(ds)}
	if include {
		out["payload"] = ev.Payload
	}
	write(w, 200, out)
}

func redactDeliveries(ds []model.Delivery) []deliveryView {
	out := make([]deliveryView, 0, len(ds))
	for _, d := range ds {
		out = append(out, redactDelivery(d))
	}
	return out
}

func (s *Server) retry(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("delivery_id"), 10, 64)
	if err != nil {
		write(w, 400, map[string]string{"error": "invalid delivery_id"})
		return
	}
	if err = s.store.RetryDelivery(r.Context(), id); err != nil {
		statusError(w, err)
		return
	}
	if ds, e := s.store.ListDeliveries(r.Context(), store.DeliveryFilter{}); e == nil {
		for _, d := range ds {
			if d.DeliveryID == id && s.wake != nil {
				s.wake(d.Channel)
			}
		}
	}
	write(w, 200, map[string]any{"delivery_id": id, "status": "pending"})
}

func (s *Server) replay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Channels []string `json:"channels"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	}
	newEventID, err := s.store.ReplayEventWithID(r.Context(), r.PathValue("event_id"), req.Channels)
	if err != nil {
		statusError(w, err)
		return
	}
	channels := req.Channels
	if len(channels) == 0 {
		for ch := range s.currentCfg().Channels {
			channels = append(channels, ch)
		}
	}
	for _, ch := range channels {
		if s.wake != nil {
			s.wake(ch)
		}
	}
	write(w, 200, map[string]any{"event_id": newEventID, "source_event_id": r.PathValue("event_id"), "status": "replayed", "channels": channels})
}

func (s *Server) purge(w http.ResponseWriter, r *http.Request) {
	st := s.currentCfg().Storage
	res, err := s.store.Prune(r.Context(), st.SucceededRetention, st.DeadRetention)
	if err != nil {
		write(w, 500, map[string]string{"error": err.Error()})
		return
	}
	write(w, 200, res)
}

func (s *Server) test(w http.ResponseWriter, r *http.Request) {
	var req testRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		write(w, 400, map[string]string{"error": "invalid JSON"})
		return
	}
	sev, err := model.ParseSeverity(req.Severity)
	if err != nil {
		write(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if req.Source == "" {
		req.Source = "admin"
	}
	if req.Title == "" {
		req.Title = "alert-relay test"
	}
	if req.Body == "" {
		req.Body = "test notification"
	}
	channels := []string{}
	if req.Channel != "" {
		channels = []string{req.Channel}
	} else if req.Route != "" {
		var e error
		channels, e = router.Resolve(s.currentCfg(), req.Route, sev)
		if e != nil {
			write(w, 400, map[string]string{"error": e.Error()})
			return
		}
	} else {
		write(w, 400, map[string]string{"error": "channel or route is required"})
		return
	}
	ev := buildTestEvent(req, sev)
	results := map[string]any{}
	for _, ch := range channels {
		if s.pool == nil {
			results[ch] = map[string]any{"ok": false, "error": "worker unavailable"}
			continue
		}
		res, err := s.pool.SendDirect(r.Context(), ch, ev)
		if err != nil {
			results[ch] = map[string]any{"ok": false, "code": res.Code, "error": model.RedactText(err.Error())}
		} else {
			results[ch] = map[string]any{"ok": true, "code": res.Code}
		}
	}
	write(w, 200, map[string]any{"event_id": ev.EventID, "results": results})
}

func buildTestEvent(req testRequest, sev model.Severity) model.Event {
	now := time.Now()
	return model.Event{EventID: model.NewEventID(), Source: req.Source, Route: req.Route, Severity: sev, Payload: model.Payload{Title: req.Title, Body: req.Body, Severity: sev, Source: req.Source, Host: req.Host, ActionURL: req.ActionURL, ActionLabel: req.ActionLabel, Timestamp: now}, ReceivedAt: now, ExpiresAt: now.Add(time.Hour)}
}

func statusError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		write(w, 404, map[string]string{"error": err.Error()})
	} else {
		write(w, 500, map[string]string{"error": err.Error()})
	}
}
func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

type UnixClient struct {
	client *http.Client
	base   string
}

func NewUnixClient(socketPath string) *UnixClient {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}
	return &UnixClient{client: &http.Client{Transport: tr}, base: "http://unix"}
}
func (c *UnixClient) Do(ctx context.Context, method, path string, body any) (map[string]any, int, error) {
	v, status, err := c.Request(ctx, method, path, body)
	if err != nil {
		return nil, status, err
	}
	if v == nil {
		return map[string]any{}, status, nil
	}
	if m, ok := v.(map[string]any); ok {
		return m, status, nil
	}
	return map[string]any{"data": v}, status, nil
}

func (c *UnixClient) Request(ctx context.Context, method, path string, body any) (any, int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	var out any
	err = json.NewDecoder(resp.Body).Decode(&out)
	return out, resp.StatusCode, err
}

func (c *UnixClient) Get(ctx context.Context, path string) (map[string]any, int, error) {
	return c.Do(ctx, http.MethodGet, path, nil)
}
