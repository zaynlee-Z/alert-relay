package model

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Severity is the normalized importance of an event.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// ParseSeverity normalizes common severity aliases. Empty input defaults to warning.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "warning", "warn":
		if strings.TrimSpace(raw) == "" {
			return SeverityWarning, nil
		}
		return SeverityWarning, nil
	case "info", "debug", "notice", "ok", "resolved":
		return SeverityInfo, nil
	case "critical", "crit", "err", "error", "fatal", "emerg", "high", "alert":
		return SeverityCritical, nil
	default:
		return "", errors.New("unknown severity: " + raw)
	}
}

// Rank returns an ordering where critical is highest.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

var idEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewEventID creates a lexicographically sortable 26-character identifier.
// Its first 48 bits are the Unix millisecond timestamp and its remaining 80
// bits are generated using crypto/rand.
func NewEventID() string {
	var b [16]byte
	now := time.Now().UnixMilli()
	for i := 5; i >= 0; i-- {
		b[i] = byte(now)
		now >>= 8
	}
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err)
	}
	return idEncoding.EncodeToString(b[:])
}

// Payload is the normalized notification body.
type Payload struct {
	Title          string            `json:"title" yaml:"title"`
	Body           string            `json:"body" yaml:"body"`
	Severity       Severity          `json:"severity" yaml:"severity"`
	Source         string            `json:"source" yaml:"source"`
	Host           string            `json:"host" yaml:"host"`
	Tags           []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
	Timestamp      time.Time         `json:"timestamp" yaml:"timestamp"`
	Meta           map[string]string `json:"meta,omitempty" yaml:"meta,omitempty"`
	HTML           string            `json:"html,omitempty" yaml:"html,omitempty"`
	Fields         []Field           `json:"fields,omitempty" yaml:"fields,omitempty"`
	ActionURL      string            `json:"action_url,omitempty" yaml:"action_url,omitempty"`
	ActionLabel    string            `json:"action_label,omitempty" yaml:"action_label,omitempty"`
	LogoURL        string            `json:"logo_url,omitempty" yaml:"logo_url,omitempty"`
	ExtractedLinks []ActionLink      `json:"extracted_links,omitempty" yaml:"extracted_links,omitempty"`
}

// ActionLink is a safe, user-facing action extracted from a notification.
type ActionLink struct {
	Label string `json:"label" yaml:"label"`
	URL   string `json:"url" yaml:"url"`
}

// Field is a structured fact displayed by the channel renderers.
type Field struct {
	Label     string `json:"label" yaml:"label"`
	Value     string `json:"value" yaml:"value"`
	Monospace bool   `json:"monospace,omitempty" yaml:"monospace,omitempty"`
}

// Event is a persisted normalized notification.
type Event struct {
	EventID      string    `json:"event_id"`
	Source       string    `json:"source"`
	Route        string    `json:"route"`
	Severity     Severity  `json:"severity"`
	Fingerprint  []byte    `json:"fingerprint,omitempty"`
	Payload      Payload   `json:"payload"`
	PayloadBytes []byte    `json:"payload_bytes,omitempty"`
	ReceivedAt   time.Time `json:"received_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	RepeatCount  int       `json:"repeat_count,omitempty"`
}

// DeliveryState is the queue state of a channel delivery.
type DeliveryState string

const (
	DeliveryPending    DeliveryState = "pending"
	DeliveryLeased     DeliveryState = "leased"
	DeliverySucceeded  DeliveryState = "succeeded"
	DeliveryDead       DeliveryState = "dead"
	DeliverySuppressed DeliveryState = "suppressed"
)

// Delivery tracks one channel attempt for an event.
type Delivery struct {
	DeliveryID    int64         `json:"delivery_id"`
	EventID       string        `json:"event_id"`
	Channel       string        `json:"channel"`
	State         DeliveryState `json:"state"`
	Attempt       int           `json:"attempt"`
	NextAttemptAt time.Time     `json:"next_attempt_at"`
	LeaseToken    []byte        `json:"lease_token,omitempty"`
	LeaseUntil    time.Time     `json:"lease_until,omitempty"`
	LastCode      int           `json:"last_code,omitempty"`
	LastError     string        `json:"last_error,omitempty"`
	CreatedAt     time.Time     `json:"created_at"`
	SentAt        time.Time     `json:"sent_at,omitempty"`
}

var (
	bearerRE   = regexp.MustCompile(`(?i)(\bbearer\s+)[A-Za-z0-9._~+/-]+=*`)
	userinfoRE = regexp.MustCompile(`(?i)(://[^/:\s]+:)[^@/\s]+(@)`)
	botRE      = regexp.MustCompile(`(?i)(\bbot\d+:)[A-Za-z0-9_-]+`)
	barkRE     = regexp.MustCompile(`(?i)(https?://[^/\s]*(?:day\.app|bark)[^/]*/)[^/?\s]+`)
	secretRE   = regexp.MustCompile(`(?i)(\b(?:password|token|secret|api[_-]?key)\s*=\s*)[^\s,;&]+`)
)

// RedactText removes common credential forms from diagnostic text.
func RedactText(s string) string {
	s = bearerRE.ReplaceAllString(s, `${1}[REDACTED]`)
	s = userinfoRE.ReplaceAllString(s, `${1}[REDACTED]${2}`)
	s = botRE.ReplaceAllString(s, `${1}[REDACTED]`)
	s = barkRE.ReplaceAllString(s, `${1}[REDACTED]`)
	return secretRE.ReplaceAllString(s, `${1}[REDACTED]`)
}

// RedactSecrets is the error/logging form of RedactText.
func RedactSecrets(s string) string { return RedactText(s) }

// SanitizeHeader strips CR, LF, NUL, and ASCII control characters.
func SanitizeHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == 0 || (r < 32) || r == 127 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
