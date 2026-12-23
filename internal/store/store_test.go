package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"github.com/zaynlee-Z/alert-relay/internal/model"
)

func TestEncryptedQueueLeasesAndDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "queue.db")
	k1 := []byte(strings.Repeat("a", 32))
	k2 := []byte(strings.Repeat("b", 32))
	old, _ := arc.NewCipher("k1", map[string][]byte{"k1": k1})
	both, _ := arc.NewCipher("k2", map[string][]byte{"k1": k1, "k2": k2})
	s, err := Open(path, old, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	in := EnqueueInput{EventID: "event-1", Source: "src", Route: "route", Severity: model.SeverityWarning, Fingerprint: []byte("fp"), Payload: model.Payload{Title: "secret title", Body: "secret body", Severity: model.SeverityWarning}, Channels: []string{"a", "b"}, IdempotencyKey: "key", DedupWindow: time.Minute}
	r, err := s.Enqueue(context.Background(), in)
	if err != nil || r.Status != "queued" {
		t.Fatalf("enqueue=%+v err=%v", r, err)
	}
	dup, err := s.Enqueue(context.Background(), in)
	if err != nil || dup.Status != "duplicate" {
		t.Fatalf("duplicate=%+v err=%v", dup, err)
	}
	in.Fingerprint = []byte("different")
	if _, err := s.Enqueue(context.Background(), in); err != ErrIdempotencyConflict {
		t.Fatalf("conflict=%v", err)
	}
	in.IdempotencyKey = "other"
	in.Fingerprint = []byte("fp")
	sup, err := s.Enqueue(context.Background(), in)
	if err != nil || sup.Status != "suppressed" {
		t.Fatalf("suppressed=%+v err=%v", sup, err)
	}
	cl, err := s.ClaimNext(context.Background(), "a", 20*time.Millisecond)
	if err != nil || cl == nil {
		t.Fatalf("claim=%v %v", cl, err)
	}
	if err := s.CompleteSuccess(context.Background(), cl.Delivery.DeliveryID, cl.Delivery.LeaseToken, 200); err != nil {
		t.Fatal(err)
	}
	cl, err = s.ClaimNext(context.Background(), "b", time.Millisecond)
	if err != nil || cl == nil {
		t.Fatalf("claim b=%v %v", cl, err)
	}
	bad := append([]byte(nil), cl.Delivery.LeaseToken...)
	bad[0] ^= 1
	if err := s.CompleteSuccess(context.Background(), cl.Delivery.DeliveryID, bad, 200); err != ErrLeaseLost {
		t.Fatalf("lease CAS=%v", err)
	}
	time.Sleep(3 * time.Millisecond)
	cl2, err := s.ClaimNext(context.Background(), "b", time.Second)
	if err != nil || cl2 == nil {
		t.Fatalf("reclaim=%v %v", cl2, err)
	}
	if err := s.CompleteRetry(context.Background(), cl2.Delivery.DeliveryID, cl2.Event.EventID, "b", cl2.Delivery.LeaseToken, time.Now(), 500, "token=secret"); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListDeliveries(context.Background(), DeliveryFilter{Channel: "b"})
	if err != nil || len(list) != 1 || !strings.Contains(list[0].LastError, "[REDACTED]") {
		t.Fatalf("deliveries=%+v err=%v", list, err)
	}
	if _, err := s.Rekey(context.Background(), both); err != nil {
		t.Fatal(err)
	}
	s.Close()
	fresh, err := Open(path, func() *arc.Cipher { c, _ := arc.NewCipher("k2", map[string][]byte{"k2": k2}); return c }(), int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if got, err := fresh.ClaimNext(context.Background(), "b", time.Second); err != nil || got == nil {
		t.Fatalf("rekey claim=%v err=%v", got, err)
	}
	for _, f := range []string{path, path + "-wal"} {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "secret title") || strings.Contains(string(b), "secret body") {
			t.Fatalf("plaintext leaked in %s", f)
		}
	}
}

func TestStorageBudgetAndPrune(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.db")
	s, err := Open(path, nil, int64(1))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Enqueue(context.Background(), EnqueueInput{Source: "s", Route: "r", Fingerprint: []byte("f"), Payload: model.Payload{Body: "x"}, Channels: []string{"c"}})
	if err != ErrStorageFull {
		t.Fatalf("storage budget error = %v", err)
	}
	s.Close()
	path = filepath.Join(t.TempDir(), "prune.db")
	s, err = Open(path, nil, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r, err := s.Enqueue(context.Background(), EnqueueInput{Source: "s", Route: "r", ExpiresAt: time.Now().Add(-time.Second), Fingerprint: []byte("f"), Payload: model.Payload{Body: "x"}, Channels: []string{"c"}})
	if err != nil {
		t.Fatal(err)
	}
	cl, err := s.ClaimNext(context.Background(), "c", time.Second)
	if err != nil || cl != nil {
		t.Fatal(err)
	}
	if _, err = s.Prune(context.Background(), 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetEventMeta(context.Background(), r.EventID); err == nil {
		t.Fatal("prune retained expired orphan event")
	}
}

func TestClaimExpiredPersistsDeadAndRetryDoesNotInterruptActiveLease(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "queue.db"), nil, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err := s.Enqueue(context.Background(), EnqueueInput{Source: "s", Route: "r", ExpiresAt: time.Now().Add(-time.Second), Fingerprint: []byte("expired"), Payload: model.Payload{Body: "x"}, Channels: []string{"c"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ClaimNext(context.Background(), "c", time.Second); err != nil || got != nil {
		t.Fatalf("expired claim=%v err=%v", got, err)
	}
	var state string
	if err := s.RawDB().QueryRow(`SELECT state FROM deliveries WHERE event_id=?`, res.EventID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "dead" {
		t.Fatalf("expired delivery state %q", state)
	}

	res, err = s.Enqueue(context.Background(), EnqueueInput{Source: "s", Route: "r", Fingerprint: []byte("live"), Payload: model.Payload{Body: "x"}, Channels: []string{"c"}})
	if err != nil {
		t.Fatal(err)
	}
	cl, err := s.ClaimNext(context.Background(), "c", time.Minute)
	if err != nil || cl == nil {
		t.Fatalf("live claim=%v err=%v", cl, err)
	}
	if err := s.RetryDelivery(context.Background(), cl.Delivery.DeliveryID); err != ErrNotFound {
		t.Fatalf("active lease retry=%v", err)
	}
}
