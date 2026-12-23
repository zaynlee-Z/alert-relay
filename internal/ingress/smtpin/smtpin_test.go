package smtpin

import (
	"context"
	"encoding/base64"
	"fmt"
	smtp "github.com/emersion/go-smtp"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestExtractSafeTextVariants(t *testing.T) {
	raw := "From: a@b\r\nTo: c@d\r\nContent-Type: multipart/alternative; boundary=xx\r\n\r\n--xx\r\nContent-Type: text/html\r\n\r\n<html><style>x</style><script>alert(1)</script><b>Hello</b> world\r\n--xx\r\nContent-Type: text/plain\r\n\r\nPlain text\r\n--xx--\r\n"
	if got := ExtractSafeText([]byte(raw), 100, 5, 10); got != "Plain text" {
		t.Fatalf("got %q", got)
	}
	html := "From: a\r\nContent-Type: text/html\r\n\r\n<div>Hello &amp; bye</div><script>x</script>"
	if got := ExtractSafeText([]byte(html), 100, 5, 10); !strings.Contains(got, "Hello & bye") || strings.Contains(got, "script") {
		t.Fatalf("html %q", got)
	}
	enc := base64.StdEncoding.EncodeToString([]byte("decoded"))
	msg := fmt.Sprintf("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n%s", enc)
	if got := ExtractSafeText([]byte(msg), 100, 5, 10); got != "decoded" {
		t.Fatalf("b64 %q", got)
	}
	long := "Content-Type: text/plain\r\n\r\nabcdefgh"
	if got := ExtractSafeText([]byte(long), 3, 5, 10); got != "abc" {
		t.Fatalf("truncate %q", got)
	}
}

func TestExtractSafeEmailContentPreservesHTMLMetadataAndLines(t *testing.T) {
	raw := "From: a@b\r\nSubject: Login verification code\r\nContent-Type: multipart/alternative; boundary=xx\r\n\r\n--xx\r\nContent-Type: text/plain\r\n\r\nline one\r\nline two\r\n\r\nline three\r\n--xx\r\nContent-Type: text/html\r\n\r\n<div>line one</div><div>line two</div><img alt=\"Brand logo\" src=\"https://example.com/logo.png\"><a href=\"https://example.com/login\">Sign in</a>\r\n--xx--\r\n"
	body, safe, x := ExtractSafeEmailContent([]byte(raw), 1000, 5, 10)
	if !strings.Contains(body, "line one\nline two") || strings.Contains(body, "\n\n\n") || !strings.Contains(safe, "logo.png") || x.LogoURL == "" || len(x.Links) != 1 {
		t.Fatalf("body=%q safe=%q extracted=%+v", body, safe, x)
	}
	if got := inferSeverity(mail.Header{}, "Login verification code", body); got != model.SeverityInfo {
		t.Fatalf("severity=%q", got)
	}
}

func TestExtractSafeEmailContentOmitsHiddenPreheader(t *testing.T) {
	raw := "From: sender@example.test\r\n" +
		"To: alerts@example.test\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		`<div style="display:none">hidden preheader</div><p>Real body</p>`
	body, _, _ := ExtractSafeEmailContent([]byte(raw), 1000, 5, 10)
	if strings.Contains(body, "hidden preheader") || !strings.Contains(body, "Real body") {
		t.Fatalf("unexpected extracted body %q", body)
	}
}

func TestInferSeverityHTMLCriticalMarker(t *testing.T) {
	if got := inferSeverity(mail.Header{}, "[CRITICAL] Disk down", "<div>alert</div>"); got != model.SeverityCritical {
		t.Fatalf("severity=%q", got)
	}
}

func smtpCfg() *config.RuntimeConfig {
	c := &config.RuntimeConfig{}
	c.Storage.EventTTL = time.Hour
	c.Server.SMTP.Domain = "example.com"
	c.Server.SMTP.RequireAuth = true
	c.Server.SMTP.MaxMessageBytes = 100
	c.Server.SMTP.MaxBodyBytes = 100
	c.Server.SMTP.AliasRoutes = map[string]string{"alerts@example.com": "default"}
	c.Sources = []config.SourceConfig{{Name: "src", SMTPUsername: "user", SMTPPassword: "pass", AllowedRoutes: []string{"default"}}}
	c.Routes = map[string]config.RouteConfig{"default": {Rules: []config.RouteRule{{Channels: []string{"ch"}}}}}
	c.Channels = map[string]config.ChannelConfig{"ch": {Type: "webhook"}}
	return c
}
func TestAuthAndRcpt(t *testing.T) {
	c := smtpCfg()
	st, e := store.Open(t.TempDir() + "/db")
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	s := NewServer(c, st)
	x := newSession(s, nil)
	if x.auth("user", "bad") == nil {
		t.Fatal("bad auth accepted")
	}
	if x.auth("user", "pass") != nil || !x.authed {
		t.Fatal("auth failed")
	}
	if err := x.Rcpt("evil@other.com", nil); err == nil || err.(*smtp.SMTPError).Code != 550 {
		t.Fatalf("relay err %v", err)
	}
	if err := x.Rcpt("alerts@example.com", nil); err != nil {
		t.Fatal(err)
	}
}

func TestMaxRecipientsAndAtomicMultiRouteEnqueue(t *testing.T) {
	c := smtpCfg()
	c.Server.SMTP.MaxRecipients = 1
	c.Server.SMTP.AliasRoutes["second@example.com"] = "default"
	st, err := store.Open(t.TempDir()+"/db", nil, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	x := newSession(NewServer(c, st), nil)
	x.src = &c.Sources[0]
	x.authed = true
	if err := x.Rcpt("alerts@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := x.Rcpt("second@example.com", nil); err == nil || err.(*smtp.SMTPError).Code != 452 {
		t.Fatalf("max recipients err=%v", err)
	}
	c.Server.SMTP.MaxRecipients = 10
	c.Sources[0].AllowedRoutes = []string{"default", "second"}
	c.Routes["second"] = config.RouteConfig{Rules: []config.RouteRule{{Channels: []string{"ch"}}}}
	c.Server.SMTP.AliasRoutes["second@example.com"] = "second"
	x = newSession(NewServer(c, st), nil)
	x.src = &c.Sources[0]
	x.authed = true
	if err := x.Rcpt("alerts@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := x.Rcpt("second@example.com", nil); err != nil {
		t.Fatal(err)
	}
	msg := "From: a@b\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\nhello"
	if err := x.Data(strings.NewReader(msg)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.RawDB().QueryRow(`SELECT COUNT(*) FROM events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("atomic route events=%d", n)
	}
}
func TestDataOversizeAndEnqueue(t *testing.T) {
	c := smtpCfg()
	st, e := store.Open(t.TempDir() + "/db")
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	s := NewServer(c, st)
	x := newSession(s, nil)
	x.src = &c.Sources[0]
	x.routes["default"] = true
	x.authed = true
	x.recipients = []string{"alerts@example.com"}
	msg := "From: a@b\r\nTo: alerts@example.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\nhello"
	if err := x.Data(strings.NewReader(msg)); err != nil {
		t.Fatal(err)
	}
	c.Server.SMTP.MaxMessageBytes = 10
	x.s.Cfg = c
	if err := x.Data(strings.NewReader(msg)); err == nil || err.(*smtp.SMTPError).Code != 552 {
		t.Fatalf("oversize %v", err)
	}
}
func TestRateLimit(t *testing.T) {
	c := smtpCfg()
	c.Sources[0].RateLimit = config.RateLimitConfig{Burst: 1, PerMinute: 1}
	st, e := store.Open(t.TempDir() + "/db")
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	s := NewServer(c, st)
	x := newSession(s, nil)
	x.src = &c.Sources[0]
	x.routes["default"] = true
	msg := "From: a@b\r\nSubject: hi\r\n\r\nhello"
	_ = x.Data(strings.NewReader(msg))
	if err := x.Data(strings.NewReader(msg)); err == nil || err.(*smtp.SMTPError).Code != 450 {
		t.Fatalf("rate %v", err)
	}
}

func TestAllowedRoutesOnlyEnqueueSelectedRoute(t *testing.T) {
	c := smtpCfg()
	c.Server.SMTP.AliasRoutes = nil
	c.Sources[0].AllowedRoutes = []string{"route-one", "route-two"}
	c.Routes = map[string]config.RouteConfig{
		"route-one": {Rules: []config.RouteRule{{Channels: []string{"ch-one"}}}},
		"route-two": {Rules: []config.RouteRule{{Channels: []string{"ch-two"}}}},
	}
	c.Channels = map[string]config.ChannelConfig{
		"ch-one": {Type: "webhook"},
		"ch-two": {Type: "webhook"},
	}
	st, err := store.Open(t.TempDir() + "/db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(c, st)
	x := newSession(s, nil)
	if err := x.auth("user", "pass"); err != nil {
		t.Fatal(err)
	}
	if err := x.Rcpt("route-one@example.com", nil); err != nil {
		t.Fatal(err)
	}
	msg := "From: a@b\r\nTo: route-one@example.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\nhello"
	if err := x.Data(strings.NewReader(msg)); err != nil {
		t.Fatal(err)
	}
	deliveries, err := st.ListDeliveries(context.Background(), store.DeliveryFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deliveries) != 1 || deliveries[0].Channel != "ch-one" {
		t.Fatalf("deliveries = %#v", deliveries)
	}
}

func TestNoAuthCIDRLocalRecipientRouting(t *testing.T) {
	c := smtpCfg()
	c.Server.SMTP.RequireAuth = false
	c.Server.SMTP.AliasRoutes = nil
	c.Server.SMTP.AllowNoAuthCIDRs = []string{"127.0.0.0/8"}
	c.Sources = []config.SourceConfig{{Name: "smtp-local", AllowedRoutes: []string{"default"}}}
	c.Routes["other"] = config.RouteConfig{Rules: []config.RouteRule{{Channels: []string{"ch"}}}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("TCP listeners unavailable: %v", err)
	}
	c.Server.SMTP.Listen = ln.Addr().String()
	_ = ln.Close()
	st, err := store.Open(t.TempDir() + "/db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(c, st)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client, err := smtp.Dial(c.Server.SMTP.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Mail("sender@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Rcpt("default@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Rcpt("other@example.com", nil); err == nil {
		t.Fatal("unauthorized local route accepted")
	} else if smtpErr, ok := err.(*smtp.SMTPError); !ok || smtpErr.Code != 550 {
		t.Fatalf("unauthorized route error = %v", err)
	}
}

func TestAliasRouteMustBeAllowedBySource(t *testing.T) {
	c := smtpCfg()
	c.Server.SMTP.AliasRoutes = map[string]string{"alerts@example.com": "restricted"}
	c.Routes["restricted"] = config.RouteConfig{Rules: []config.RouteRule{{Channels: []string{"ch"}}}}
	c.Sources[0].AllowedRoutes = []string{"default"}
	st, err := store.Open(t.TempDir() + "/db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	x := newSession(NewServer(c, st), nil)
	x.src = &c.Sources[0]
	if err := x.Rcpt("alerts@example.com", nil); err == nil {
		t.Fatal("alias route outside allowed_routes accepted")
	} else if smtpErr, ok := err.(*smtp.SMTPError); !ok || smtpErr.Code != 550 {
		t.Fatalf("alias route error = %v", err)
	}
}

var _ = model.SeverityWarning
