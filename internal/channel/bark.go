package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"io"
	"net/http"
)

type BarkSender struct {
	Name   string
	Config config.ChannelConfig
	Client *http.Client
}

func NewBarkSender(n string, c config.ChannelConfig) *BarkSender {
	return &BarkSender{Name: n, Config: c, Client: newHTTPClient(c)}
}
func (s *BarkSender) Send(ctx context.Context, e model.Event, d model.Delivery) (DeliveryResult, error) {
	level := "passive"
	if e.Severity == model.SeverityWarning {
		level = "active"
	}
	if e.Severity == model.SeverityCritical {
		level = "timeSensitive"
	}
	b, _ := json.Marshal(map[string]string{"title": e.Payload.Title, "body": e.Payload.Body, "group": s.Config.Group, "level": level})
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

func NewBark(name string, c config.ChannelConfig) Sender { return NewBarkSender(name, c) }
