package smtpin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"github.com/zaynlee-Z/alert-relay/internal/router"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Server struct {
	Cfg     *config.RuntimeConfig
	Store   *store.Store
	Limiter *policy.RateLimiter
	Wake    func(string)

	mu        sync.Mutex
	servers   []*smtp.Server
	listeners []net.Listener
	done      chan struct{}
}

func New(cfg *config.RuntimeConfig, st *store.Store, args ...interface{}) *Server {
	return NewServer(cfg, st, args...)
}
func NewServer(cfg *config.RuntimeConfig, st *store.Store, args ...interface{}) *Server {
	var lim *policy.RateLimiter
	var wake func(string)
	for _, arg := range args {
		switch v := arg.(type) {
		case *policy.RateLimiter:
			lim = v
		case func(string):
			wake = v
		}
	}
	if lim == nil {
		lim = policy.NewRateLimiter()
	}
	return &Server{Cfg: cfg, Store: st, Limiter: lim, Wake: wake}
}
func (s *Server) Backend() smtp.Backend {
	return smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) { return newSession(s, c), nil })
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.servers) > 0 {
		return nil
	}

	var tlsCfg *tls.Config
	if s.Cfg.Server.TLS.Enabled || s.Cfg.Server.SMTP.ImplicitTLSListen != "" {
		var err error
		tlsCfg, err = tlsConfig(s.Cfg.Server.TLS)
		if err != nil {
			return err
		}
	}

	backend := s.Backend()
	var servers []*smtp.Server
	var listeners []net.Listener
	closeListeners := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}
	addServer := func(addr string, implicit bool) error {
		var l net.Listener
		var err error
		if implicit {
			l, err = tls.Listen("tcp", addr, tlsCfg)
		} else {
			l, err = net.Listen("tcp", addr)
		}
		if err != nil {
			return err
		}
		srv := smtp.NewServer(backend)
		srv.Addr = addr
		srv.Domain = s.Cfg.Server.SMTP.Domain
		srv.TLSConfig = tlsCfg
		srv.MaxRecipients = s.Cfg.Server.SMTP.MaxRecipients
		srv.ReadTimeout, srv.WriteTimeout = 15*time.Second, 15*time.Second
		servers = append(servers, srv)
		listeners = append(listeners, l)
		return nil
	}

	plainAddr := s.Cfg.Server.SMTP.Listen
	if plainAddr == "" && s.Cfg.Server.SMTP.ImplicitTLSListen == "" {
		plainAddr = ":smtp"
	}
	if plainAddr != "" {
		if err := addServer(plainAddr, false); err != nil {
			closeListeners()
			return err
		}
	}
	if implicitAddr := s.Cfg.Server.SMTP.ImplicitTLSListen; implicitAddr != "" {
		if err := addServer(implicitAddr, true); err != nil {
			closeListeners()
			return err
		}
	}

	s.servers = servers
	s.listeners = listeners
	s.done = make(chan struct{})
	for i, srv := range servers {
		l := listeners[i]
		go func() { _ = srv.Serve(l) }()
	}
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

func (s *Server) Close() error {
	s.mu.Lock()
	servers := s.servers
	listeners := s.listeners
	s.servers = nil
	s.listeners = nil
	if s.done != nil {
		close(s.done)
		s.done = nil
	}
	s.mu.Unlock()

	var firstErr error
	for _, srv := range servers {
		if err := srv.Close(); err != nil && err != smtp.ErrServerClosed && firstErr == nil {
			firstErr = err
		}
	}
	// A listener may not have been registered by Serve yet when Close is
	// called immediately after Start. Close the bound listeners directly too.
	for _, l := range listeners {
		if err := l.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func tlsConfig(c config.TLSConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

type session struct {
	s          *Server
	c          *smtp.Conn
	src        *config.SourceConfig
	authed     bool
	routes     map[string]bool
	recipients []string
}

func newSession(s *Server, c *smtp.Conn) *session {
	return &session{s: s, c: c, routes: map[string]bool{}}
}
func (x *session) AuthMechanisms() []string { return []string{"PLAIN", "LOGIN"} }
func (x *session) Auth(mech string) (sasl.Server, error) {
	if !x.s.Cfg.Server.SMTP.RequireAuth {
		return nil, smtp.ErrAuthUnsupported
	}
	if strings.EqualFold(mech, "PLAIN") {
		return sasl.NewPlainServer(func(identity, user, pass string) error { return x.auth(user, pass) }), nil
	}
	if strings.EqualFold(mech, "LOGIN") {
		return &loginServer{auth: func(user, pass string) error { return x.auth(user, pass) }}, nil
	}
	return nil, smtp.ErrAuthUnknownMechanism
}
func (x *session) auth(user, pass string) error {
	for i := range x.s.Cfg.Sources {
		src := &x.s.Cfg.Sources[i]
		if src.SMTPUsername == user && passwordMatches(pass, src) {
			x.src = src
			x.authed = true
			return nil
		}
	}
	return smtp.ErrAuthFailed
}
func passwordMatches(pass string, src *config.SourceConfig) bool {
	if src.SMTPPassword != "" && constantPassword(pass, src.SMTPPassword) {
		return true
	}
	if src.SMTPPasswordHash == "" {
		return false
	}
	h := sha256.Sum256([]byte(pass))
	raw := strings.TrimSpace(src.SMTPPasswordHash)
	if len(raw) == 64 {
		if b, e := hex.DecodeString(raw); e == nil {
			return len(b) == len(h) && constantBytes(b, h[:])
		}
	}
	return constantPassword(pass, raw)
}
func constantBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
func constantPassword(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
func (x *session) Reset() {
	x.recipients = nil
	x.routes = map[string]bool{}
}
func (x *session) Logout() error { return nil }
func (x *session) Mail(from string, opts *smtp.MailOptions) error {
	if x.s.Cfg.Server.SMTP.RequireAuth && !x.authed {
		return smtp.ErrAuthRequired
	}
	if x.src == nil {
		x.src = x.localSource()
	}
	if x.src == nil {
		return smtp.ErrAuthRequired
	}
	return nil
}
func (x *session) localSource() *config.SourceConfig {
	var ip net.IP
	if x.c != nil && x.c.Conn() != nil {
		ip = remoteIP(x.c.Conn().RemoteAddr())
	}
	for i := range x.s.Cfg.Sources {
		if x.s.Cfg.Sources[i].Name == "smtp-local" || x.s.Cfg.Sources[i].Name == "anonymous-local" {
			for _, raw := range x.s.Cfg.Server.SMTP.AllowNoAuthCIDRs {
				if _, n, e := net.ParseCIDR(raw); e == nil && n.Contains(ip) {
					return &x.s.Cfg.Sources[i]
				}
			}
		}
	}
	return nil
}
func (x *session) Rcpt(to string, opts *smtp.RcptOptions) error {
	if x.src == nil {
		return smtp.ErrAuthRequired
	}
	addr := strings.ToLower(strings.Trim(strings.TrimSpace(to), "<>"))
	if len(x.recipients) >= 10 {
		return &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 5, 3}, Message: "Too many recipients"}
	}
	if route, ok := x.s.Cfg.Server.SMTP.AliasRoutes[addr]; ok {
		if !x.routeAllowed(route) {
			return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Relaying denied"}
		}
		x.routes[route] = true
		x.recipients = append(x.recipients, addr)
		return nil
	}
	parts := strings.Split(addr, "@")
	if len(parts) == 2 && strings.EqualFold(parts[1], x.s.Cfg.Server.SMTP.Domain) && x.routeAllowed(parts[0]) {
		x.routes[parts[0]] = true
		x.recipients = append(x.recipients, addr)
		return nil
	}
	return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Relaying denied"}
}
func (x *session) routeAllowed(route string) bool {
	if x.src == nil {
		return false
	}
	if _, ok := x.s.Cfg.Routes[route]; !ok {
		return false
	}
	if len(x.src.AllowedRoutes) == 0 {
		return true
	}
	for _, allowed := range x.src.AllowedRoutes {
		if allowed == route {
			return true
		}
	}
	return false
}
func (x *session) Data(r io.Reader) error {
	if len(x.routes) == 0 {
		return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "No valid recipients"}
	}
	max := x.s.Cfg.Server.SMTP.MaxMessageBytes
	if max <= 0 {
		max = 262144
	}
	raw, e := io.ReadAll(io.LimitReader(r, max+1))
	if e != nil {
		return e
	}
	if int64(len(raw)) > max {
		return &smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 3, 4}, Message: "Message size exceeds limit"}
	}
	msg, e := mail.ReadMessage(bytes.NewReader(raw))
	if e != nil {
		return &smtp.SMTPError{Code: 451, Message: "Invalid message"}
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	subject = model.SanitizeHeader(subject)
	body := ExtractSafeText(raw, x.s.Cfg.Server.SMTP.MaxBodyBytes, 5, 10)
	if !x.s.allowRate(x.src) {
		return &smtp.SMTPError{Code: 450, EnhancedCode: smtp.EnhancedCode{4, 2, 9}, Message: "Rate limited"}
	}
	for route := range x.routes {
		p := model.Payload{Title: subject, Body: body, Severity: model.SeverityWarning, Source: x.src.Name}
		chs, er := router.Resolve(x.s.Cfg, route, p.Severity)
		if er != nil {
			return &smtp.SMTPError{Code: 451, Message: er.Error()}
		}
		fp := policy.Fingerprint(x.src.Name, route, p.Severity, p.Title, p.Body)
		pj, _ := json.Marshal(p)
		_, er = x.s.Store.Enqueue(context.Background(), store.EnqueueInput{Source: x.src.Name, Route: route, Severity: p.Severity, Fingerprint: fp, Payload: p, PayloadJSON: pj, ExpiresAt: time.Now().Add(x.s.Cfg.Storage.EventTTL), Channels: chs})
		if er != nil {
			if er == store.ErrStorageFull {
				return &smtp.SMTPError{Code: 452, Message: "Insufficient storage"}
			}
			return &smtp.SMTPError{Code: 451, Message: "Temporary database failure"}
		}
		if x.s.Wake != nil {
			for _, ch := range chs {
				x.s.Wake(ch)
			}
		}
	}
	return nil
}
func (s *Server) allowRate(src *config.SourceConfig) bool {
	if src == nil || src.RateLimit.Burst <= 0 || src.RateLimit.PerMinute <= 0 {
		return true
	}
	ok, _ := s.Limiter.Allow(src.Name, src.RateLimit.Burst, float64(src.RateLimit.PerMinute))
	return ok
}
func remoteIP(a net.Addr) net.IP {
	if a == nil {
		return nil
	}
	h, _, e := net.SplitHostPort(a.String())
	if e != nil {
		h = a.String()
	}
	return net.ParseIP(h)
}

func ExtractSafeText(raw []byte, maxBody int64, maxDepth, maxParts int) string {
	msg, e := mail.ReadMessage(bytes.NewReader(raw))
	if e != nil {
		return ""
	}
	if maxBody <= 0 {
		maxBody = 32768
	}
	var plain, htmlText string
	parts := 0
	var walk func(*multipart.Reader, int)
	walk = func(mr *multipart.Reader, depth int) {
		if depth > maxDepth {
			return
		}
		for {
			if parts >= maxParts {
				return
			}
			p, e := mr.NextPart()
			if e != nil {
				return
			}
			parts++
			disp := strings.ToLower(p.Header.Get("Content-Disposition"))
			ct := p.Header.Get("Content-Type")
			media, params, _ := mime.ParseMediaType(ct)
			if strings.HasPrefix(media, "multipart/") {
				b, _ := io.ReadAll(io.LimitReader(p, maxBody+1))
				if boundary := params["boundary"]; boundary != "" {
					walk(multipart.NewReader(bytes.NewReader(b), boundary), depth+1)
				}
				continue
			}
			if strings.Contains(disp, "attachment") || (!strings.HasPrefix(media, "text/") && media != "") {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(p, maxBody+1))
			b = decodeTransferEncoding(b, p.Header.Get("Content-Transfer-Encoding"))
			if media == "text/plain" && plain == "" {
				plain = cleanText(string(b))
			}
			if media == "text/html" && htmlText == "" {
				htmlText = stripHTML(string(b))
			}
		}
	}
	ct, params, _ := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/") {
		if b := params["boundary"]; b != "" {
			walk(multipart.NewReader(msg.Body, b), 1)
		}
	} else {
		b, _ := io.ReadAll(io.LimitReader(msg.Body, maxBody+1))
		b = decodeTransferEncoding(b, msg.Header.Get("Content-Transfer-Encoding"))
		if ct == "text/html" {
			htmlText = stripHTML(string(b))
		} else {
			plain = cleanText(string(b))
		}
	}
	if plain != "" {
		return truncate(plain, maxBody)
	}
	return truncate(htmlText, maxBody)
}

func decodeTransferEncoding(b []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		if dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), "")); err == nil {
			return dec
		}
	case "quoted-printable":
		if dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b))); err == nil {
			return dec
		}
	}
	return b
}

func cleanText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0 || r < 32 && r != '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

var (
	blockTagRE = regexp.MustCompile(`(?is)<(?:script|style)[^>]*>.*?</(?:script|style)>`)
	tagRE      = regexp.MustCompile(`(?is)<[^>]+>`)
)

func stripHTML(s string) string {
	s = blockTagRE.ReplaceAllString(s, " ")
	return cleanText(html.UnescapeString(tagRE.ReplaceAllString(s, " ")))
}
func truncate(s string, n int64) string {
	r := []rune(s)
	if int64(len(r)) > n {
		r = r[:n]
	}
	return string(r)
}

type loginServer struct {
	auth func(string, string) error
	step int
	user string
}

func (l *loginServer) Next(resp []byte) ([]byte, bool, error) {
	if l.step == 0 {
		l.step = 1
		if len(resp) > 0 {
			l.user = string(resp)
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	}
	if l.step == 1 {
		if l.user == "" {
			l.user = string(resp)
			l.step = 2
			return []byte("Password:"), false, nil
		}
		l.step = 2
	}
	return nil, true, l.auth(l.user, string(resp))
}
