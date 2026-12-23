package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testCfg() *config.RuntimeConfig {
	c := &config.RuntimeConfig{}
	c.Server.MaxBodyBytes = 64
	c.Storage.EventTTL = time.Hour
	c.Sources = []config.SourceConfig{{Name: "src", DefaultRoute: "default", AllowedRoutes: []string{"default", "alt"}, RateLimit: config.RateLimitConfig{Burst: 10, PerMinute: 100}}}
	tok := sha256.Sum256([]byte("secret"))
	c.Sources[0].TokenHash = tok
	c.Sources[0].HasTokenHash = true
	c.Routes = map[string]config.RouteConfig{"default": {Rules: []config.RouteRule{{Channels: []string{"ch"}}}}, "alt": {Rules: []config.RouteRule{{Channels: []string{"ch"}}}}}
	c.Channels = map[string]config.ChannelConfig{"ch": {Type: "webhook"}}
	return c
}
func testServer(t *testing.T, wake func(string)) (*Server, *store.Store) {
	t.Helper()
	st, e := store.Open(t.TempDir() + "/db.sqlite")
	if e != nil {
		t.Fatal(e)
	}
	return NewServer(testCfg(), st, wake), st
}
func req(s *Server, method, path, ct, body, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", ct)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func TestHealthMetrics(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	if w.Code != 200 {
		t.Fatalf("health %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.SetBreakerProbe(func(string) bool { return true })
	s.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(w.Body.String(), "alert_relay_db_bytes") || !strings.Contains(w.Body.String(), "alert_relay_breaker_open") {
		t.Fatal(w.Body.String())
	}
}
func TestNotifyFormatsAuthAndWake(t *testing.T) {
	var got []string
	s, st := testServer(t, func(ch string) { got = append(got, ch) })
	defer st.Close()
	for _, tc := range []struct{ ct, body string }{{"application/json", `{"title":"T","body":"B","severity":"warning"}`}, {"application/x-www-form-urlencoded", "title=T&body=B&severity=warning"}, {"text/plain", "hello"}} {
		w := req(s, "POST", "/v1/notify", tc.ct, tc.body, "secret")
		if w.Code != 202 {
			t.Fatalf("%s got %d %s", tc.ct, w.Code, w.Body.String())
		}
	}
	if len(got) == 0 {
		t.Fatal("wake not called")
	}
	if req(s, "POST", "/v1/notify", "application/json", `{"body":"x","severity":"warning"}`, "bad").Code != 401 {
		t.Fatal("auth")
	}
	r := httptest.NewRequest("POST", "/v1/notify/no", bytes.NewBufferString(`{"body":"x","severity":"warning"}`))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("route %d", w.Code)
	}
}

func TestNotifyPreservesCallerSourceInPayload(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	s.cfg.Server.MaxBodyBytes = 512
	for _, source := range []string{"komari", "vpskit"} {
		body := fmt.Sprintf(`{"title":"T-%s","body":"B","severity":"warning","source":"%s"}`, source, source)
		w := req(s, "POST", "/v1/notify", "application/json", body, "secret")
		if w.Code != 202 {
			t.Fatalf("source %q status %d: %s", source, w.Code, w.Body.String())
		}
		claimed, err := st.ClaimNext(context.Background(), "ch", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if claimed == nil {
			t.Fatalf("source %q was not queued", source)
		}
		if claimed.Event.Source != "src" || claimed.Payload.Source != source {
			t.Fatalf("source %q persisted event source=%q payload source=%q", source, claimed.Event.Source, claimed.Payload.Source)
		}
	}
}
func TestNotifyIdempotencyDedupAndOversize(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	body := `{"body":"x","severity":"warning"}`
	r := httptest.NewRequest("POST", "/v1/notify", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "k")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("POST", "/v1/notify", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "k")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatal(w.Code)
	}
	r = httptest.NewRequest("POST", "/v1/notify", strings.NewReader(strings.Repeat("x", 100)))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "text/plain")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatalf("oversize %d", w.Code)
	}
}
func TestHMACAndCORS(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	s.cfg.Sources[0].HMACSecret = []byte("h")
	body := `{"body":"x","severity":"warning"}`
	ts := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte("h"))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write([]byte(body))
	r := httptest.NewRequest("POST", "/v1/notify", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Timestamp", ts)
	r.Header.Set("X-Signature-256", hex.EncodeToString(mac.Sum(nil)))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatalf("valid hmac %d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("POST", "/v1/notify", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Timestamp", ts)
	r.Header.Set("X-Signature-256", "00")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("bad hmac %d", w.Code)
	}
	s.cfg.Server.CORSOrigins = []string{"https://x"}
	r = httptest.NewRequest("OPTIONS", "/v1/notify", nil)
	r.Header.Set("Origin", "https://x")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal(w.Code)
	}
}

func TestCORSOriginsAndHMACReplay(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	s.cfg.Server.CORSOrigins = []string{"https://allowed.example"}
	for _, origin := range []string{"", "https://allowed.example"} {
		r := httptest.NewRequest("OPTIONS", "/v1/notify", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 204 {
			t.Fatalf("origin %q status %d", origin, w.Code)
		}
		if origin == "" && w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("empty origin received CORS header")
		}
		if origin != "" && w.Header().Get("Vary") != "Origin" {
			t.Fatal("missing Vary header")
		}
	}
	r := httptest.NewRequest("OPTIONS", "/v1/notify", nil)
	r.Header.Set("Origin", "https://blocked.example")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("blocked origin status %d", w.Code)
	}

	s.cfg.Server.CORSOrigins = nil
	s.cfg.Sources[0].HMACSecret = []byte("h")
	body := `{"body":"x","severity":"warning"}`
	ts := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte("h"))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write([]byte(body))
	for i := 0; i < 2; i++ {
		r = httptest.NewRequest("POST", "/v1/notify", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer secret")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Timestamp", ts)
		r.Header.Set("X-Signature-256", hex.EncodeToString(mac.Sum(nil)))
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if i == 0 && w.Code != 202 {
			t.Fatalf("first signed request %d", w.Code)
		}
		if i == 1 && w.Code != 401 {
			t.Fatalf("replay status %d", w.Code)
		}
	}
}

func TestDedupKeyIsHashed(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	s.cfg.Server.MaxBodyBytes = 512
	s.cfg.Routes["default"] = config.RouteConfig{FieldMap: config.FieldMap{DedupKey: "dedup_key"}, Rules: []config.RouteRule{{Channels: []string{"ch"}}}}
	body := `{"title":"t","body":"b","severity":"warning","dedup_key":"plaintext-dedup"}`
	r := httptest.NewRequest("POST", "/v1/notify", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatalf("status %d", w.Code)
	}
	var fp []byte
	if err := st.RawDB().QueryRow(`SELECT fingerprint FROM events LIMIT 1`).Scan(&fp); err != nil {
		t.Fatal(err)
	}
	if string(fp) == "plaintext-dedup" || len(fp) != sha256.Size {
		t.Fatalf("dedup fingerprint leaked or wrong length: %q", fp)
	}
}

func TestSetConfigUpdatesSourceTokenLive(t *testing.T) {
	s, st := testServer(t, nil)
	defer st.Close()
	next := testCfg()
	next.Sources[0].TokenHash = sha256.Sum256([]byte("new-secret"))
	s.SetConfig(next)
	if w := req(s, "POST", "/v1/notify", "application/json", `{"body":"x","severity":"warning"}`, "secret"); w.Code != 401 {
		t.Fatalf("old token status %d", w.Code)
	}
	if w := req(s, "POST", "/v1/notify", "application/json", `{"body":"x","severity":"warning"}`, "new-secret"); w.Code != 202 {
		t.Fatalf("new token status %d", w.Code)
	}
}

var _ = model.SeverityWarning
