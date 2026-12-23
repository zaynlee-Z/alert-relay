package model

import (
	"strings"
	"testing"
)

func TestSeverity(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Severity
	}{{"debug", SeverityInfo}, {"warn", SeverityWarning}, {"fatal", SeverityCritical}, {"", SeverityWarning}} {
		got, err := ParseSeverity(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseSeverity(%q) = %q, %v", tc.in, got, err)
		}
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Fatal("unknown severity accepted")
	}
	if SeverityCritical.Rank() <= SeverityWarning.Rank() {
		t.Fatal("severity rank ordering")
	}
}

func TestEventID(t *testing.T) {
	a, b := NewEventID(), NewEventID()
	if len(a) != 26 || len(b) != 26 {
		t.Fatalf("unexpected ID lengths %d %d", len(a), len(b))
	}
	if a == b {
		t.Fatal("IDs collided")
	}
}

func TestRedactionAndHeader(t *testing.T) {
	s := RedactText("Authorization: Bearer abc.def password=hunter2 https://u:pw@example.test bot123:AA-token https://api.day.app/device-key/path")
	for _, secret := range []string{"abc.def", "hunter2", "pw@", "AA-token", "device-key"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked in %q", secret, s)
		}
	}
	if got := SanitizeHeader("a\r\nb\x00\x01c"); got != "abc" {
		t.Fatalf("header = %q", got)
	}
}
