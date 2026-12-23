package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/render"
	"io"
	"net/http"
)

type BarkSender struct {
	Name       string
	Config     config.ChannelConfig
	Client     *http.Client
	RenderOpts render.Options
}

func NewBarkSender(n string, c config.ChannelConfig) *BarkSender {
	return &BarkSender{Name: n, Config: c, Client: newHTTPClient(c)}
}
func (s *BarkSender) Send(ctx context.Context, e model.Event, d model.Delivery) (DeliveryResult, error) {
	msg := render.RenderBarkWithOptions(e, s.renderOpts())
	payload := map[string]any{"title": msg.Title, "subtitle": msg.Subtitle, "body": msg.Body, "group": s.Config.Group, "level": msg.Level}
	if msg.Copy != "" {
		payload["copy"] = msg.Copy
	} else if msg.URL != "" {
		payload["url"] = msg.URL
	}
	b, _ := json.Marshal(payload)
	target := s.Config.ResolvedURL
	if target == "" {
		target = s.Config.URL
	}
	req, er := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if er != nil {
		return DeliveryResult{}, sanitizeError(er)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, er := s.Client.Do(req)
	if er != nil {
		return DeliveryResult{}, classify(0, 0, sanitizeError(er))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return DeliveryResult{Code: resp.StatusCode}, classify(resp.StatusCode, 0, fmt.Errorf("bark status %d", resp.StatusCode))
	}
	return DeliveryResult{Code: resp.StatusCode}, nil
}

func (s *BarkSender) renderOpts() render.Options {
	if s.RenderOpts == (render.Options{}) {
		return render.DefaultOptions()
	}
	return s.RenderOpts
}

func NewBark(name string, c config.ChannelConfig) Sender { return NewBarkSender(name, c) }
