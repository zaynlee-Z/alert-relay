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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type TelegramSender struct {
	Name   string
	Config config.ChannelConfig
	Client *http.Client
}

func NewTelegramSender(n string, c config.ChannelConfig) *TelegramSender {
	return &TelegramSender{Name: n, Config: c, Client: newHTTPClient(c)}
}
func (s *TelegramSender) Send(ctx context.Context, e model.Event, d model.Delivery) (DeliveryResult, error) {
	base := s.Config.APIBase
	if base == "" {
		base = "https://api.telegram.org"
	}
	url := strings.TrimRight(base, "/") + "/bot" + s.Config.BotToken + "/sendMessage"
	text := fmt.Sprintf("[%s] %s\n\n%s\n\nSource: %s | ID: %s", strings.ToUpper(string(e.Severity)), e.Payload.Title, e.Payload.Body, e.Source, e.EventID)
	text = truncateRunes(text, 4000)
	body, _ := json.Marshal(map[string]any{"chat_id": s.Config.ChatID, "text": text})
	req, er := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if er != nil {
		return DeliveryResult{}, sanitizeError(er)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, er := s.Client.Do(req)
	if er != nil {
		return DeliveryResult{}, classify(0, 0, sanitizeError(er))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		retry := parseRetry(resp, b)
		return DeliveryResult{Code: resp.StatusCode, RetryAfter: retry}, classify(resp.StatusCode, retry, fmt.Errorf("telegram status %d", resp.StatusCode))
	}
	return DeliveryResult{Code: resp.StatusCode}, nil
}
func parseRetry(resp *http.Response, b []byte) time.Duration {
	if v := resp.Header.Get("Retry-After"); v != "" {
		if n, e := strconv.Atoi(v); e == nil {
			return time.Duration(n) * time.Second
		}
	}
	var x struct {
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if json.Unmarshal(b, &x) == nil && x.Parameters.RetryAfter > 0 {
		return time.Duration(x.Parameters.RetryAfter) * time.Second
	}
	return 0
}
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	r = r[:n]
	for len(r) > 0 && !utf8.ValidString(string(r)) {
		r = r[:len(r)-1]
	}
	return string(r)
}

func NewTelegram(name string, c config.ChannelConfig) Sender { return NewTelegramSender(name, c) }
