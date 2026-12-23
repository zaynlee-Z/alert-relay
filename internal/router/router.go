package router

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
)

func Resolve(cfg *config.RuntimeConfig, routeName string, sev model.Severity) ([]string, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	r, ok := cfg.Routes[routeName]
	if !ok {
		return nil, fmt.Errorf("route %q not found", routeName)
	}
	seen := map[string]bool{}
	out := []string{}
	for _, rule := range r.Rules {
		match := len(rule.Severities) == 0
		for _, s := range rule.Severities {
			ps, e := model.ParseSeverity(s)
			if e == nil && ps == sev {
				match = true
				break
			}
		}
		if match {
			for _, ch := range rule.Channels {
				if !seen[ch] {
					seen[ch] = true
					out = append(out, ch)
				}
			}
		}
	}
	return out, nil
}

func NormalizeGenericJSON(raw []byte, fm config.FieldMap) (model.Payload, string, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return model.Payload{}, "", err
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return model.Payload{}, "", errors.New("JSON payload must be an object")
	}
	get := func(path string, aliases ...string) any {
		if path != "" {
			if v, ok := lookup(obj, path); ok {
				return v
			}
		}
		for _, a := range aliases {
			if v, ok := lookup(obj, a); ok {
				return v
			}
		}
		return nil
	}
	title := cleanString(get(fm.Title, "title", "subject", "summary", "event"))
	body := stringValue(get(fm.Body, "body", "message", "text", "content", "description"))
	sevRaw := cleanString(get(fm.Severity, "severity", "level"))
	sev := model.SeverityWarning
	if sevRaw == "" {
		sev = inferSeverity(title)
	} else {
		var e error
		sev, e = model.ParseSeverity(sevRaw)
		if e != nil {
			return model.Payload{}, "", e
		}
	}
	source := cleanString(get(fm.Source, "source", "sender", "service", "name", "host"))
	host := cleanString(get(fm.Host, "host", "node", "server", "hostname"))
	if host == "" {
		host = source
	}
	tags := stringSlice(get(fm.Tags, "tags", "keys"))
	htmlBody := stringValue(get("html"))
	actionURL := cleanString(get("action_url"))
	actionLabel := cleanString(get("action_label"))
	var fields []model.Field
	if rawFields := get("fields"); rawFields != nil {
		if arr, ok := rawFields.([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					label, value := cleanString(m["label"]), cleanString(m["value"])
					if label != "" && value != "" {
						mono, _ := m["monospace"].(bool)
						fields = append(fields, model.Field{Label: label, Value: value, Monospace: mono})
					}
				}
			}
		}
	}
	ts := parseTime(get(fm.Timestamp, "timestamp", "time"))
	dedup := cleanString(get(fm.DedupKey, "dedup_key", "fingerprint"))
	if title == "" && body == "" {
		return model.Payload{}, "", errors.New("title or body is required")
	}
	return model.Payload{Title: model.SanitizeHeader(title), Body: body, Severity: sev, Source: source, Host: model.SanitizeHeader(host), Tags: tags, Timestamp: ts, Meta: map[string]string{}, HTML: htmlBody, Fields: fields, ActionURL: actionURL, ActionLabel: actionLabel}, dedup, nil
}

func lookup(root any, path string) (any, bool) {
	cur := root
	for _, part := range strings.Split(path, ".") {
		switch x := cur.(type) {
		case map[string]any:
			var ok bool
			cur, ok = x[part]
			if !ok {
				return nil, false
			}
		case []any:
			i, e := strconv.Atoi(part)
			if e != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			cur = x[i]
		default:
			return nil, false
		}
	}
	return cur, true
}
func cleanString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case fmt.Stringer:
		return strings.TrimSpace(x.String())
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}
func stringValue(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}
func parseTime(v any) time.Time {
	switch x := v.(type) {
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, e := time.Parse(layout, strings.TrimSpace(x)); e == nil {
				return t
			}
		}
		if i, e := strconv.ParseInt(strings.TrimSpace(x), 10, 64); e == nil {
			return unixTime(i)
		}
	case float64:
		return unixTime(int64(x))
	case json.Number:
		if i, e := x.Int64(); e == nil {
			return unixTime(i)
		}
	}
	return time.Time{}
}
func unixTime(i int64) time.Time {
	if i > 1e12 {
		return time.UnixMilli(i)
	}
	return time.Unix(i, 0)
}
func stringSlice(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s := cleanString(e); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	case string:
		parts := strings.Split(x, ",")
		out := []string{}
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func NormalizeForm(values url.Values) (model.Payload, string, error) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := values.Get(k); v != "" {
				return v
			}
		}
		return ""
	}
	title := get("title", "subject", "summary", "event")
	body := get("body", "message", "text", "content", "description")
	sevRaw := get("severity", "level")
	sev := model.SeverityWarning
	if strings.TrimSpace(sevRaw) == "" {
		sev = inferSeverity(title)
	} else {
		var e error
		sev, e = model.ParseSeverity(sevRaw)
		if e != nil {
			return model.Payload{}, "", e
		}
	}
	if strings.TrimSpace(title) == "" && strings.TrimSpace(body) == "" {
		return model.Payload{}, "", errors.New("title or body is required")
	}
	tags := stringSlice(get("tags", "keys"))
	ts := parseTime(get("timestamp", "time"))
	dedup := get("dedup_key", "fingerprint")
	source := get("source", "sender", "service", "name", "host")
	host := get("host", "node", "server", "hostname")
	if strings.TrimSpace(host) == "" {
		host = source
	}
	return model.Payload{Title: model.SanitizeHeader(strings.TrimSpace(title)), Body: body, Severity: sev, Source: source, Host: model.SanitizeHeader(host), Tags: tags, Timestamp: ts}, dedup, nil
}
func NormalizePlainText(body []byte, headerTitle string) (model.Payload, error) {
	title := model.SanitizeHeader(strings.TrimSpace(headerTitle))
	text := string(body)
	if title == "" && strings.TrimSpace(text) == "" {
		return model.Payload{}, errors.New("title or body is required")
	}
	sev := inferSeverity(title)
	return model.Payload{Title: title, Body: text, Severity: sev}, nil
}

func inferSeverity(title string) model.Severity {
	lower := strings.ToLower(title)
	for _, marker := range []string{"offline", "down", "unreachable", "critical", "fatal", "panic", "离线", "宕机", "不可达", "失联", "严重"} {
		if strings.Contains(lower, marker) {
			return model.SeverityCritical
		}
	}
	for _, marker := range []string{"resolved", "recovered", "online", "恢复", "上线"} {
		if strings.Contains(lower, marker) {
			return model.SeverityInfo
		}
	}
	return model.SeverityWarning
}
