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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type TelegramSender struct {
	Name       string
	Config     config.ChannelConfig
	Client     *http.Client
	RenderOpts render.Options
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
	msg := render.RenderTelegram(e, s.renderOpts())
	buttons := msg.InlineButtons
	build := func(text string, htmlMode bool, rows [][]render.TelegramButton) map[string]any {
		p := map[string]any{"chat_id": s.Config.ChatID, "text": text, "disable_web_page_preview": true}
		if htmlMode {
			p["parse_mode"] = "HTML"
		}
		if len(rows) > 0 {
			kb := make([][]map[string]any, 0, len(rows))
			for _, row := range rows {
				r := make([]map[string]any, 0, len(row))
				for _, b := range row {
					btn := map[string]any{"text": b.Text}
					if b.CopyText != "" {
						btn["copy_text"] = map[string]string{"text": b.CopyText}
					} else if b.URL != "" {
						btn["url"] = b.URL
					}
					r = append(r, btn)
				}
				if len(r) > 0 {
					kb = append(kb, r)
				}
			}
			if len(kb) > 0 {
				p["reply_markup"] = map[string]any{"inline_keyboard": kb}
			}
		}
		return p
	}
	do := func(payload map[string]any) (*http.Response, []byte, error) {
		body, _ := json.Marshal(payload)
		req, er := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if er != nil {
			return nil, nil, er
		}
		req.Header.Set("Content-Type", "application/json")
		resp, er := s.Client.Do(req)
		if er != nil {
			return nil, nil, er
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return resp, b, nil
	}
	resp, b, er := do(build(msg.HTML, true, buttons))
	if er != nil {
		return DeliveryResult{}, classify(0, 0, sanitizeError(er))
	}
	hasCopy := false
	for _, row := range buttons {
		for _, b := range row {
			if b.CopyText != "" {
				hasCopy = true
			}
		}
	}
	if resp.StatusCode == http.StatusBadRequest && hasCopy {
		stripped := make([][]render.TelegramButton, len(buttons))
		for i, row := range buttons {
			for _, b := range row {
				if b.CopyText == "" {
					stripped[i] = append(stripped[i], b)
				}
			}
		}
		resp, b, er = do(build(msg.HTML, true, stripped))
		if er != nil {
			return DeliveryResult{}, classify(0, 0, sanitizeError(er))
		}
	}
	if resp.StatusCode == http.StatusBadRequest && telegramMarkupFailure(b) {
		resp, b, er = do(build(truncateRunes(msg.Plain, 3950), false, nil))
		if er != nil {
			return DeliveryResult{}, classify(0, 0, sanitizeError(er))
		}
	}
	if resp.StatusCode/100 != 2 {
		retry := parseRetry(resp, b)
		return DeliveryResult{Code: resp.StatusCode, RetryAfter: retry}, classify(resp.StatusCode, retry, fmt.Errorf("telegram status %d", resp.StatusCode))
	}
	return DeliveryResult{Code: resp.StatusCode}, nil
}

func (s *TelegramSender) renderOpts() render.Options {
	if s.RenderOpts == (render.Options{}) {
		return render.DefaultOptions()
	}
	return s.RenderOpts
}

func telegramMarkupFailure(b []byte) bool {
	l := strings.ToLower(string(b))
	for _, x := range []string{"parse", "entities", "reply_markup", "can't"} {
		if strings.Contains(l, x) {
			return true
		}
	}
	return false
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
