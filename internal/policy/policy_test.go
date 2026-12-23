package policy

import (
	"testing"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/model"
)

func TestRateLimiterFingerprintAndBackoff(t *testing.T) {
	now := time.Unix(0, 0)
	r := NewRateLimiter(func() time.Time { return now })
	if ok, _ := r.Allow("source", 2, 60); !ok {
		t.Fatal("first token denied")
	}
	if ok, _ := r.Allow("source", 2, 60); !ok {
		t.Fatal("second token denied")
	}
	if ok, wait := r.Allow("source", 2, 60); ok || wait <= 0 {
		t.Fatalf("expected rate limit, got %v %v", ok, wait)
	}
	now = now.Add(time.Second)
	if ok, _ := r.Allow("source", 2, 60); !ok {
		t.Fatal("refilled token denied")
	}
	a := Fingerprint(" s ", "r", model.SeverityWarning, " title ", "body\r\ntext")
	b := Fingerprint("s", "r", model.SeverityWarning, "title", "body text")
	if string(a) != string(b) {
		t.Fatal("fingerprint normalization mismatch")
	}
	if got := NextBackoff(3, time.Second, 10*time.Second, 0, 0); got != 4*time.Second {
		t.Fatalf("backoff = %v", got)
	}
}

func TestBreaker(t *testing.T) {
	now := time.Unix(0, 0)
	r := NewBreakerRegistry(func() time.Time { return now })
	r.RecordFailure("webhook", 2, time.Second, 4*time.Second)
	if ok, _ := r.Allow("webhook"); !ok {
		t.Fatal("breaker opened too early")
	}
	r.RecordFailure("webhook", 2, time.Second, 4*time.Second)
	if ok, wait := r.Allow("webhook"); ok || wait <= 0 {
		t.Fatalf("breaker should be open: %v %v", ok, wait)
	}
	now = now.Add(time.Second)
	if ok, _ := r.Allow("webhook"); !ok {
		t.Fatal("half-open probe denied")
	}
	r.RecordSuccess("webhook")
	if r.Snapshot()["webhook"] != BreakerClosed {
		t.Fatal("breaker did not reset")
	}
}

func TestClassifiers(t *testing.T) {
	if ClassifyHTTPStatus(500) != ErrTransient || ClassifyHTTPStatus(404) != ErrPermanent {
		t.Fatal("HTTP classification")
	}
	if ClassifySMTPCode(450) != ErrTransient || ClassifySMTPCode(550) != ErrPermanent {
		t.Fatal("SMTP classification")
	}
}
