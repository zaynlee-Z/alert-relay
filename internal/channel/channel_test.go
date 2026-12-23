package channel

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/emersion/go-smtp"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func resp(code int, body string, h http.Header) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: h}
}
func event() model.Event {
	return model.Event{EventID: "evt1", Source: "src", Route: "r", Severity: model.SeverityCritical, Payload: model.Payload{Title: "Title", Body: "Body", Severity: model.SeverityCritical}, ReceivedAt: time.Now()}
}

func TestTelegramSender(t *testing.T) {
	var got map[string]any
	var reqBody string
	c := config.ChannelConfig{APIBase: "https://tg", BotToken: "tok", ChatID: "123"}
	s := NewTelegramSender("x", c)
	s.Client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		reqBody = string(b)
		return resp(200, "{}", nil), nil
	})}
	if _, err := s.Send(context.Background(), event(), model.Delivery{}); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal([]byte(reqBody), &got) != nil {
		t.Fatal("bad json")
	}
	if got["chat_id"] != "123" {
		t.Fatalf("chat id %v", got["chat_id"])
	}
	// retry_after parsing and classification
	s.Client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		return resp(429, `{"parameters":{"retry_after":3}}`, nil), nil
	})}
	res, err := s.Send(context.Background(), event(), model.Delivery{})
	var se *SendError
	if !errors.As(err, &se) || se.Kind != policy.ErrTransient || res.RetryAfter != 3*time.Second {
		t.Fatalf("retry err=%v res=%+v", err, res)
	}
	s.Client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) { return resp(400, `{}`, nil), nil })}
	_, err = s.Send(context.Background(), event(), model.Delivery{})
	if !errors.As(err, &se) || se.Kind != policy.ErrPermanent {
		t.Fatalf("expected permanent, %v", err)
	}
	// 4000 rune truncation
	long := event()
	long.Payload.Body = strings.Repeat("界", 5000)
	s.Client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		return resp(200, "{}", nil), nil
	})}
	s.Send(context.Background(), long, model.Delivery{})
	if len([]rune(got["text"].(string))) > 4000 {
		t.Fatal("not truncated")
	}
}

func TestBarkPayloadLevels(t *testing.T) {
	for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityWarning, model.SeverityInfo} {
		var got map[string]string
		s := NewBarkSender("b", config.ChannelConfig{URL: "https://b", Group: "g"})
		s.Client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &got)
			return resp(200, "", nil), nil
		})}
		e := event()
		e.Severity = sev
		if _, err := s.Send(context.Background(), e, model.Delivery{}); err != nil {
			t.Fatal(err)
		}
		want := map[model.Severity]string{model.SeverityCritical: "timeSensitive", model.SeverityWarning: "active", model.SeverityInfo: "passive"}[sev]
		if got["level"] != want {
			t.Fatalf("%s got %s", sev, got["level"])
		}
	}
}

func TestWebhookTemplateHeadersAndRedirect(t *testing.T) {
	s := NewWebhookSender("w", config.ChannelConfig{URL: "https://hook", BodyTemplate: "{{.title}}/{{.event_id}}", Headers: map[string]string{"X-Test": "ok"}})
	var body string
	var hdr http.Header
	s.Client = &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		hdr = r.Header.Clone()
		return resp(200, "", nil), nil
	})}
	if _, err := s.Send(context.Background(), event(), model.Delivery{}); err != nil {
		t.Fatal(err)
	}
	if body != "Title/evt1" || hdr.Get("X-Test") != "ok" || hdr.Get("X-Notification-ID") != "evt1" {
		t.Fatalf("body=%q hdr=%v", body, hdr)
	}
	if s.Client == nil {
		t.Fatal()
	}
	// default redirect policy blocks cross-host
	w := NewWebhookSender("w", config.ChannelConfig{})
	if err := w.Client.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "https", Host: "evil"}}, []*http.Request{{URL: &url.URL{Scheme: "https", Host: "good"}}}); err != http.ErrUseLastResponse {
		t.Fatal("redirect not blocked")
	}
}

func TestSMTPHelpers(t *testing.T) {
	if got := sanitizeAddr("a\r\nb@example.com"); strings.ContainsAny(got, "\r\n") {
		t.Fatal("injection")
	}
	if got := model.SanitizeHeader("x\r\ny"); got != "xy" {
		t.Fatal(got)
	}
	e := classifySMTP(&smtp.SMTPError{Code: 550, Message: "x"})
	var se *SendError
	if !errors.As(e, &se) || se.Kind != policy.ErrPermanent {
		t.Fatal(e)
	}
	e = classifySMTP(&smtp.SMTPError{Code: 450, Message: "x"})
	if !errors.As(e, &se) || se.Kind != policy.ErrTransient {
		t.Fatal(e)
	}
}

func TestChannelErrorRedaction(t *testing.T) {
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: errors.New("connection failed")}
	})
	for _, sender := range []Sender{
		NewTelegramSender("tg", config.ChannelConfig{APIBase: "https://api.example/botSECRET/send", BotToken: "SECRET"}),
		NewBarkSender("bark", config.ChannelConfig{URL: "https://api.example/DEVICE-SECRET"}),
	} {
		switch x := sender.(type) {
		case *TelegramSender:
			x.Client = &http.Client{Transport: rt}
		case *BarkSender:
			x.Client = &http.Client{Transport: rt}
		}
		_, err := sender.Send(context.Background(), event(), model.Delivery{})
		if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "DEVICE-SECRET") {
			t.Fatalf("secret leaked in %v", err)
		}
	}
}

func TestWebhookRedirectDowngrade(t *testing.T) {
	w := NewWebhookSender("w", config.ChannelConfig{})
	if err := w.Client.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "http", Host: "good"}}, []*http.Request{{URL: &url.URL{Scheme: "https", Host: "good"}}}); err != http.ErrUseLastResponse {
		t.Fatal("scheme downgrade not blocked")
	}
}
