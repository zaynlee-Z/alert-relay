package channel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"io"
	"net/http"
	"strings"
	"sync"
	"text/template"
)

type WebhookSender struct {
	Name   string
	Config config.ChannelConfig
	Client *http.Client
	tmpl   *template.Template
	tmplMu sync.Mutex
}

func NewWebhookSender(n string, c config.ChannelConfig) *WebhookSender {
	w := &WebhookSender{Name: n, Config: c}
	w.Client = &http.Client{Timeout: c.Timeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipVerify}}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && via[0].URL.Host != req.URL.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	return w
}
func (w *WebhookSender) Send(ctx context.Context, e model.Event, d model.Delivery) (DeliveryResult, error) {
	data := map[string]any{"event_id": e.EventID, "source": e.Source, "route": e.Route, "severity": e.Severity, "host": e.Payload.Host, "title": e.Payload.Title, "body": e.Payload.Body, "tags": e.Payload.Tags, "timestamp": e.ReceivedAt}
	text := w.Config.BodyTemplate
	if text == "" {
		b, _ := json.Marshal(data)
		text = string(b)
	} else {
		w.tmplMu.Lock()
		if w.tmpl == nil {
			t, er := template.New("body").Funcs(template.FuncMap{"json": func(v any) string { b, _ := json.Marshal(v); return string(b) }}).Parse(text)
			if er != nil {
				w.tmplMu.Unlock()
				return DeliveryResult{}, er
			}
			w.tmpl = t
		}
		tmpl := w.tmpl
		w.tmplMu.Unlock()
		var b bytes.Buffer
		if er := tmpl.Execute(&b, data); er != nil {
			return DeliveryResult{}, er
		}
		text = b.String()
	}
	target := w.Config.ResolvedURL
	if target == "" {
		target = w.Config.URL
	}
	req, er := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(text))
	if er != nil {
		return DeliveryResult{}, er
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Notification-ID", e.EventID)
	for k, v := range w.Config.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Notification-ID", e.EventID)
	resp, er := w.Client.Do(req)
	if er != nil {
		return DeliveryResult{}, classify(0, 0, er)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return DeliveryResult{Code: resp.StatusCode}, classify(resp.StatusCode, 0, fmt.Errorf("webhook status %d", resp.StatusCode))
	}
	return DeliveryResult{Code: resp.StatusCode}, nil
}

func NewWebhook(name string, c config.ChannelConfig) Sender { return NewWebhookSender(name, c) }
