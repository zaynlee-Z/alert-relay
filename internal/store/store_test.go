package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	_ "modernc.org/sqlite"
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

func TestRepeatCountTracksObservationAndPendingSuppression(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "repeat.db"), nil, int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	base := EnqueueInput{Source: "s", Route: "r", Severity: model.SeverityInfo, Fingerprint: []byte("same"), Payload: model.Payload{Body: "x"}, Channels: []string{"c"}}
	for i := 0; i < 3; i++ {
		in := base
		in.EventID = fmt.Sprintf("e-%d", i)
		if _, err := s.Enqueue(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	for want := 1; want <= 3; want++ {
		cl, err := s.ClaimNext(context.Background(), "c", time.Minute)
		if err != nil || cl == nil {
			t.Fatalf("claim=%v err=%v", cl, err)
		}
		if cl.Event.RepeatCount != want {
			t.Fatalf("repeat=%d want=%d", cl.Event.RepeatCount, want)
		}
		if err := s.CompleteSuccess(context.Background(), cl.Delivery.DeliveryID, cl.Delivery.LeaseToken, 200); err != nil {
			t.Fatal(err)
		}
	}
	in := base
	in.EventID = "pending"
	in.Fingerprint = []byte("pending-fp")
	in.DedupWindow = time.Hour
	if _, err := s.Enqueue(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	in.EventID = "suppressed"
	r, err := s.Enqueue(context.Background(), in)
	if err != nil || r.Status != "suppressed" {
		t.Fatalf("suppressed=%+v err=%v", r, err)
	}
	cl, err := s.ClaimNext(context.Background(), "c", time.Minute)
	if err != nil || cl == nil || cl.Event.RepeatCount != 2 {
		t.Fatalf("pending repeat=%v err=%v", cl, err)
	}
}

func TestMigrationAddsRepeatCountToExistingEventsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE events(event_id TEXT PRIMARY KEY,source TEXT NOT NULL,route TEXT NOT NULL,severity TEXT NOT NULL,fingerprint BLOB NOT NULL,payload_enc BLOB NOT NULL,payload_bytes INTEGER NOT NULL,received_at INTEGER NOT NULL,expires_at INTEGER NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var count int
	if err := s.RawDB().QueryRow(`SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='repeat_count'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("repeat_count=%d err=%v", count, err)
	}
}
