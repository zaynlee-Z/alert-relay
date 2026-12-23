package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	arc "github.com/zaynlee-Z/alert-relay/internal/crypto"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	_ "modernc.org/sqlite"
)

var (
	ErrStorageFull         = errors.New("storage full")
	ErrIdempotencyConflict = errors.New("idempotency key conflict")
	ErrLeaseLost           = errors.New("delivery lease lost")
	ErrNotFound            = errors.New("not found")
)

type Store struct {
	mu         sync.Mutex
	db         *sql.DB
	cipher     *arc.Cipher
	cipherMu   sync.RWMutex
	maxDBBytes int64
	path       string
}
type Options struct {
	DBPath     string
	Cipher     *arc.Cipher
	MaxDBBytes int64
}
type EnqueueInput struct {
	EventID, Source, Route string
	Severity               model.Severity
	Fingerprint            []byte
	Payload                model.Payload
	PayloadJSON            []byte
	ReceivedAt, ExpiresAt  time.Time
	IdempotencyKey         string
	DedupWindow            time.Duration
	Channels               []string
	TargetChannels         []string
}
type EnqueueResult struct {
	EventID string
	Status  string
}
type ClaimedDelivery struct {
	Delivery    model.Delivery
	Event       model.Event
	Payload     model.Payload
	PayloadJSON []byte
}
type DeliveryFilter struct {
	EventID, Channel string
	DeliveryID       int64
	States           []model.DeliveryState
	Limit            int
}
type EventMeta struct {
	EventID, Source, Route string
	Severity               model.Severity
	Fingerprint            []byte
	ReceivedAt, ExpiresAt  time.Time
	PayloadBytes           int64
}
type PruneStats struct{ Deliveries, Events, IdempotencyKeys int64 }
type RekeyStats struct{ Events, Deliveries int64 }
type StatsResult struct {
	DBBytes            int64
	Events, Deliveries int64
	ByChannel          map[string]map[model.DeliveryState]int64
	OldestPendingAge   time.Duration
}

func Open(path string, args ...interface{}) (*Store, error) {
	var cipher *arc.Cipher
	var max int64
	for _, a := range args {
		switch x := a.(type) {
		case *arc.Cipher:
			cipher = x
		case int64:
			max = x
		case int:
			max = int64(x)
		case Options:
			cipher = x.Cipher
			max = x.MaxDBBytes
		}
	}
	if path == "" {
		return nil, errors.New("database path required")
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("database path %s is a symlink", path)
	}
	if max <= 0 {
		max = 4 << 20
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Dir(path), 0700)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db, cipher: cipher, maxDBBytes: max, path: path}
	_ = os.Chmod(path, 0600)
	for _, q := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000", "PRAGMA auto_vacuum=INCREMENTAL", "PRAGMA secure_delete=ON"} {
		if _, err = db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err = s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0600)
	return s, nil
}

func NewStore(path string, args ...interface{}) (*Store, error) { return Open(path, args...) }
func OpenWithOptions(opts Options) (*Store, error)              { return Open(opts.DBPath, opts) }
func (s *Store) migrate() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS events(event_id TEXT PRIMARY KEY,source TEXT NOT NULL,route TEXT NOT NULL,severity TEXT NOT NULL,fingerprint BLOB NOT NULL,payload_enc BLOB NOT NULL,payload_bytes INTEGER NOT NULL,received_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,repeat_count INTEGER NOT NULL DEFAULT 1); CREATE INDEX IF NOT EXISTS events_fp_idx ON events(source,fingerprint,received_at); CREATE TABLE IF NOT EXISTS idempotency_keys(source TEXT NOT NULL,idempotency_key TEXT NOT NULL,fingerprint BLOB NOT NULL,event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,expires_at INTEGER NOT NULL,PRIMARY KEY(source,idempotency_key)); CREATE TABLE IF NOT EXISTS deliveries(delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,channel TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','leased','succeeded','dead','suppressed')),attempt INTEGER NOT NULL DEFAULT 0,next_attempt_at INTEGER NOT NULL,lease_token BLOB,lease_until INTEGER,last_code INTEGER,last_error_enc BLOB,created_at INTEGER NOT NULL,sent_at INTEGER,UNIQUE(event_id,channel)); CREATE INDEX IF NOT EXISTS deliveries_ready_idx ON deliveries(channel,state,next_attempt_at); CREATE INDEX IF NOT EXISTS deliveries_lease_idx ON deliveries(state,lease_until)`)
	if err != nil {
		return err
	}
	rows, err := s.db.Query(`PRAGMA table_info(events)`)
	if err != nil {
		return err
	}
	hasRepeat := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var def any
		_ = rows.Scan(&cid, &name, &typ, &notnull, &def, &pk)
		if name == "repeat_count" {
			hasRepeat = true
		}
	}
	rows.Close()
	if !hasRepeat {
		_, err = s.db.Exec(`ALTER TABLE events ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1`)
	}
	return err
}
func nowMS(t time.Time) int64  { return t.UnixMilli() }
func (s *Store) begin() error  { _, err := s.db.Exec("BEGIN IMMEDIATE"); return err }
func (s *Store) rollback()     { _, _ = s.db.Exec("ROLLBACK") }
func (s *Store) commit() error { _, e := s.db.Exec("COMMIT"); return e }
func (s *Store) bytesUsed() (int64, error) {
	var p, sz int64
	if err := s.db.QueryRow("PRAGMA page_count").Scan(&p); err != nil {
		return 0, err
	}
	if err := s.db.QueryRow("PRAGMA page_size").Scan(&sz); err != nil {
		return 0, err
	}
	total := p * sz
	for _, suffix := range []string{"-wal", "-shm"} {
		if st, err := os.Stat(s.path + suffix); err == nil {
			total += st.Size()
		} else if !os.IsNotExist(err) {
			return 0, err
		}
	}
	return total, nil
}
func (s *Store) SetCipher(cipher *arc.Cipher) {
	s.cipherMu.Lock()
	s.cipher = cipher
	s.cipherMu.Unlock()
}
func (s *Store) crypt(plain []byte, aad string) ([]byte, error) {
	s.cipherMu.RLock()
	cipher := s.cipher
	s.cipherMu.RUnlock()
	if cipher == nil {
		return append([]byte(nil), plain...), nil
	}
	return cipher.Encrypt(plain, []byte(aad))
}
func (s *Store) decrypt(blob []byte, aad string) ([]byte, error) {
	s.cipherMu.RLock()
	cipher := s.cipher
	s.cipherMu.RUnlock()
	if cipher == nil {
		return append([]byte(nil), blob...), nil
	}
	p, _, e := cipher.Decrypt(blob, []byte(aad))
	return p, e
}

func (s *Store) Enqueue(ctx context.Context, in EnqueueInput) (res EnqueueResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if len(in.Channels) == 0 {
		in.Channels = in.TargetChannels
	}
	if in.EventID == "" {
		in.EventID = model.NewEventID()
	}
	if in.ReceivedAt.IsZero() {
		in.ReceivedAt = time.Now()
	}
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = in.ReceivedAt.Add(24 * time.Hour)
	}
	if len(in.PayloadJSON) == 0 {
		in.PayloadJSON, err = json.Marshal(in.Payload)
		if err != nil {
			return
		}
	}
	if err = s.begin(); err != nil {
		return
	}
	defer s.rollback()
	var e error
	now := nowMS(in.ReceivedAt)
	if in.IdempotencyKey != "" {
		var fp []byte
		var id string
		var exp int64
		e = s.db.QueryRow(`SELECT fingerprint,event_id,expires_at FROM idempotency_keys WHERE source=? AND idempotency_key=?`, in.Source, in.IdempotencyKey).Scan(&fp, &id, &exp)
		if e == nil && exp > now {
			if string(fp) != string(in.Fingerprint) {
				return res, ErrIdempotencyConflict
			}
			return EnqueueResult{EventID: id, Status: "duplicate"}, nil
		}
		if e == nil && exp <= now {
			_, _ = s.db.Exec(`DELETE FROM idempotency_keys WHERE source=? AND idempotency_key=?`, in.Source, in.IdempotencyKey)
		}
	}
	used, e := s.bytesUsed()
	if e != nil {
		return res, e
	}
	projected := int64(len(in.PayloadJSON) + len(in.Channels)*4096 + 1024)
	if used+projected > s.maxDBBytes {
		_, _ = s.db.Exec("PRAGMA wal_checkpoint(PASSIVE)")
		used, _ = s.bytesUsed()
	}
	if used+projected > s.maxDBBytes {
		return res, ErrStorageFull
	}
	if in.DedupWindow > 0 {
		var id string
		e = s.db.QueryRow(`SELECT event_id FROM events WHERE source=? AND fingerprint=? AND received_at>=? ORDER BY received_at DESC LIMIT 1`, in.Source, in.Fingerprint, nowMS(in.ReceivedAt.Add(-in.DedupWindow))).Scan(&id)
		if e == nil {
			r, e := s.db.Exec(`UPDATE events SET repeat_count=repeat_count+1 WHERE event_id=? AND EXISTS (SELECT 1 FROM deliveries WHERE event_id=? AND state='pending')`, id, id)
			if e != nil {
				return res, e
			}
			if n, e := r.RowsAffected(); e != nil {
				return res, e
			} else if n > 0 {
				if e = s.commit(); e != nil {
					return res, e
				}
			}
			return EnqueueResult{EventID: id, Status: "suppressed"}, nil
		}
	}
	var prior int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE source=? AND fingerprint=? AND received_at>=?`, in.Source, in.Fingerprint, nowMS(in.ReceivedAt.Add(-time.Hour))).Scan(&prior)
	repeatCount := prior + 1
	enc, e := s.crypt(in.PayloadJSON, in.EventID+"|events|payload_enc")
	if e != nil {
		return res, e
	}
	_, e = s.db.Exec(`INSERT INTO events(event_id,source,route,severity,fingerprint,payload_enc,payload_bytes,received_at,expires_at,repeat_count) VALUES(?,?,?,?,?,?,?,?,?,?)`, in.EventID, in.Source, in.Route, string(in.Severity), in.Fingerprint, enc, len(in.PayloadJSON), now, nowMS(in.ExpiresAt), repeatCount)
	if e != nil {
		return res, e
	}
	if in.IdempotencyKey != "" {
		_, e = s.db.Exec(`INSERT INTO idempotency_keys(source,idempotency_key,fingerprint,event_id,expires_at) VALUES(?,?,?,?,?)`, in.Source, in.IdempotencyKey, in.Fingerprint, in.EventID, nowMS(in.ExpiresAt))
		if e != nil {
			return res, e
		}
	}
	for _, ch := range in.Channels {
		if _, e = s.db.Exec(`INSERT INTO deliveries(event_id,channel,state,next_attempt_at,created_at) VALUES(?,?,?, ?,?)`, in.EventID, ch, string(model.DeliveryPending), now, now); e != nil {
			return res, e
		}
	}
	if e = s.commit(); e != nil {
		return res, e
	}
	return EnqueueResult{EventID: in.EventID, Status: "queued"}, nil
}

// EnqueueBatch persists all inputs in one transaction. Any validation or SQL
// failure rolls back every event and delivery created by the batch.
func (s *Store) EnqueueBatch(ctx context.Context, items []EnqueueInput) ([]EnqueueResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.rollback()
	var projected int64
	for i := range items {
		if len(items[i].Channels) == 0 {
			items[i].Channels = items[i].TargetChannels
		}
		if items[i].EventID == "" {
			items[i].EventID = model.NewEventID()
		}
		if items[i].ReceivedAt.IsZero() {
			items[i].ReceivedAt = time.Now()
		}
		if items[i].ExpiresAt.IsZero() {
			items[i].ExpiresAt = items[i].ReceivedAt.Add(24 * time.Hour)
		}
		if len(items[i].PayloadJSON) == 0 {
			b, err := json.Marshal(items[i].Payload)
			if err != nil {
				return nil, err
			}
			items[i].PayloadJSON = b
		}
		projected += int64(len(items[i].PayloadJSON) + len(items[i].Channels)*4096 + 1024)
	}
	used, err := s.bytesUsed()
	if err != nil {
		return nil, err
	}
	if used+projected > s.maxDBBytes {
		_, _ = s.db.Exec("PRAGMA wal_checkpoint(PASSIVE)")
		used, _ = s.bytesUsed()
	}
	if used+projected > s.maxDBBytes {
		return nil, ErrStorageFull
	}
	results := make([]EnqueueResult, 0, len(items))
	for _, in := range items {
		now := nowMS(in.ReceivedAt)
		if in.IdempotencyKey != "" {
			var fp []byte
			var id string
			var exp int64
			e := s.db.QueryRow(`SELECT fingerprint,event_id,expires_at FROM idempotency_keys WHERE source=? AND idempotency_key=?`, in.Source, in.IdempotencyKey).Scan(&fp, &id, &exp)
			if e == nil && exp > now {
				if string(fp) != string(in.Fingerprint) {
					return nil, ErrIdempotencyConflict
				}
				results = append(results, EnqueueResult{EventID: id, Status: "duplicate"})
				continue
			}
			if e == nil && exp <= now {
				if _, e = s.db.Exec(`DELETE FROM idempotency_keys WHERE source=? AND idempotency_key=?`, in.Source, in.IdempotencyKey); e != nil {
					return nil, e
				}
			}
		}
		if in.DedupWindow > 0 {
			var id string
			if e := s.db.QueryRow(`SELECT event_id FROM events WHERE source=? AND fingerprint=? AND received_at>=? ORDER BY received_at DESC LIMIT 1`, in.Source, in.Fingerprint, nowMS(in.ReceivedAt.Add(-in.DedupWindow))).Scan(&id); e == nil {
				r, e := s.db.Exec(`UPDATE events SET repeat_count=repeat_count+1 WHERE event_id=? AND EXISTS (SELECT 1 FROM deliveries WHERE event_id=? AND state='pending')`, id, id)
				if e != nil {
					return nil, e
				}
				if _, e = r.RowsAffected(); e != nil {
					return nil, e
				}
				results = append(results, EnqueueResult{EventID: id, Status: "suppressed"})
				continue
			}
		}
		var prior int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE source=? AND fingerprint=? AND received_at>=?`, in.Source, in.Fingerprint, nowMS(in.ReceivedAt.Add(-time.Hour))).Scan(&prior)
		repeatCount := prior + 1
		enc, e := s.crypt(in.PayloadJSON, in.EventID+"|events|payload_enc")
		if e != nil {
			return nil, e
		}
		if _, e = s.db.Exec(`INSERT INTO events(event_id,source,route,severity,fingerprint,payload_enc,payload_bytes,received_at,expires_at,repeat_count) VALUES(?,?,?,?,?,?,?,?,?,?)`, in.EventID, in.Source, in.Route, string(in.Severity), in.Fingerprint, enc, len(in.PayloadJSON), now, nowMS(in.ExpiresAt), repeatCount); e != nil {
			return nil, e
		}
		if in.IdempotencyKey != "" {
			if _, e = s.db.Exec(`INSERT INTO idempotency_keys(source,idempotency_key,fingerprint,event_id,expires_at) VALUES(?,?,?,?,?)`, in.Source, in.IdempotencyKey, in.Fingerprint, in.EventID, nowMS(in.ExpiresAt)); e != nil {
				return nil, e
			}
		}
		for _, ch := range in.Channels {
			if _, e = s.db.Exec(`INSERT INTO deliveries(event_id,channel,state,next_attempt_at,created_at) VALUES(?,?,?, ?,?)`, in.EventID, ch, string(model.DeliveryPending), now, now); e != nil {
				return nil, e
			}
		}
		results = append(results, EnqueueResult{EventID: in.EventID, Status: "queued"})
	}
	if err := s.commit(); err != nil {
		return nil, err
	}
	return results, nil
}

func (s *Store) ClaimNext(ctx context.Context, channel string, leaseDuration time.Duration) (*ClaimedDelivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.rollback()
	now := time.Now()
	_, _ = s.db.Exec(`UPDATE deliveries SET state='pending',lease_token=NULL,lease_until=NULL WHERE channel=? AND state='leased' AND lease_until<=?`, channel, nowMS(now))
	for {
		var did int64
		var eid string
		var attempt int
		var next, exp int64
		e := s.db.QueryRow(`SELECT d.delivery_id,d.event_id,d.attempt,d.next_attempt_at,e.expires_at FROM deliveries d JOIN events e ON e.event_id=d.event_id WHERE d.channel=? AND d.state='pending' AND d.next_attempt_at<=? ORDER BY d.next_attempt_at,d.delivery_id LIMIT 1`, channel, nowMS(now)).Scan(&did, &eid, &attempt, &next, &exp)
		if e == sql.ErrNoRows {
			if e = s.commit(); e != nil {
				return nil, e
			}
			return nil, nil
		}
		if e != nil {
			return nil, e
		}
		if exp <= nowMS(now) {
			enc, _ := s.crypt([]byte("event expired"), eid+"|"+channel+"|deliveries|last_error_enc")
			_, _ = s.db.Exec(`UPDATE deliveries SET state='dead',last_error_enc=? WHERE delivery_id=?`, enc, did)
			continue
		}
		tok := make([]byte, 16)
		if _, e = rand.Read(tok); e != nil {
			return nil, e
		}
		until := now.Add(leaseDuration)
		r, e := s.db.Exec(`UPDATE deliveries SET state='leased',attempt=attempt+1,lease_token=?,lease_until=? WHERE delivery_id=? AND state='pending'`, tok, nowMS(until), did)
		if e != nil {
			return nil, e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return nil, ErrLeaseLost
		}
		var source, route, sev string
		var fp, enc []byte
		var pbytes, received, expires, repeatCount int64
		e = s.db.QueryRow(`SELECT source,route,severity,fingerprint,payload_enc,payload_bytes,received_at,expires_at,repeat_count FROM events WHERE event_id=?`, eid).Scan(&source, &route, &sev, &fp, &enc, &pbytes, &received, &expires, &repeatCount)
		if e != nil {
			return nil, e
		}
		plain, e := s.decrypt(enc, eid+"|events|payload_enc")
		if e != nil {
			return nil, e
		}
		var payload model.Payload
		if e = json.Unmarshal(plain, &payload); e != nil {
			return nil, e
		}
		if e = s.commit(); e != nil {
			return nil, e
		}
		if repeatCount <= 0 {
			repeatCount = 1
		}
		return &ClaimedDelivery{Delivery: model.Delivery{DeliveryID: did, EventID: eid, Channel: channel, State: model.DeliveryLeased, Attempt: attempt + 1, LeaseToken: tok, LeaseUntil: until, NextAttemptAt: time.UnixMilli(next)}, Event: model.Event{EventID: eid, Source: source, Route: route, Severity: model.Severity(sev), Fingerprint: fp, Payload: payload, PayloadBytes: plain, ReceivedAt: time.UnixMilli(received), ExpiresAt: time.UnixMilli(expires), RepeatCount: int(repeatCount)}, Payload: payload, PayloadJSON: plain}, nil
	}
}

func (s *Store) cas(deliveryID int64, token []byte, state string, code int, next time.Time, eventID, channel, errMsg string) error {
	enc := []byte(nil)
	var e error
	if errMsg != "" {
		enc, e = s.crypt([]byte(model.RedactText(errMsg)), eventID+"|"+channel+"|deliveries|last_error_enc")
		if e != nil {
			return e
		}
	}
	var r sql.Result
	if state == string(model.DeliverySucceeded) {
		r, e = s.db.Exec(`UPDATE deliveries SET state='succeeded',last_code=?,sent_at=?,lease_token=NULL,lease_until=NULL WHERE delivery_id=? AND state='leased' AND lease_token=?`, code, nowMS(time.Now()), deliveryID, token)
	} else if state == string(model.DeliveryDead) {
		r, e = s.db.Exec(`UPDATE deliveries SET state='dead',last_code=?,last_error_enc=?,lease_token=NULL,lease_until=NULL WHERE delivery_id=? AND state='leased' AND lease_token=?`, code, enc, deliveryID, token)
	} else {
		r, e = s.db.Exec(`UPDATE deliveries SET state='pending',next_attempt_at=?,last_code=?,last_error_enc=?,lease_token=NULL,lease_until=NULL WHERE delivery_id=? AND state='leased' AND lease_token=?`, nowMS(next), code, enc, deliveryID, token)
	}
	if e != nil {
		return e
	}
	n, _ := r.RowsAffected()
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
}
func (s *Store) CompleteSuccess(ctx context.Context, id int64, tok []byte, code int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if e := s.begin(); e != nil {
		return e
	}
	defer s.rollback()
	e := s.cas(id, tok, string(model.DeliverySucceeded), code, time.Time{}, "", "", "")
	if e != nil {
		return e
	}
	return s.commit()
}
func (s *Store) CompleteRetry(ctx context.Context, id int64, eventID, channel string, tok []byte, next time.Time, code int, errMsg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if e := s.begin(); e != nil {
		return e
	}
	defer s.rollback()
	e := s.cas(id, tok, string(model.DeliveryPending), code, next, eventID, channel, errMsg)
	if e != nil {
		return e
	}
	return s.commit()
}
func (s *Store) CompleteDead(ctx context.Context, id int64, eventID, channel string, tok []byte, code int, errMsg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if e := s.begin(); e != nil {
		return e
	}
	defer s.rollback()
	e := s.cas(id, tok, string(model.DeliveryDead), code, time.Time{}, eventID, channel, errMsg)
	if e != nil {
		return e
	}
	return s.commit()
}

func (s *Store) MarkRemovedChannelsDead(ctx context.Context, valid map[string]bool) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if e := s.begin(); e != nil {
		return 0, e
	}
	defer s.rollback()
	rows, e := s.db.Query(`SELECT DISTINCT channel FROM deliveries WHERE state IN ('pending','leased')`)
	if e != nil {
		return 0, e
	}
	channels := []string{}
	for rows.Next() {
		var ch string
		_ = rows.Scan(&ch)
		channels = append(channels, ch)
	}
	rows.Close()
	var n int64
	for _, ch := range channels {
		if !valid[ch] {
			r, _ := s.db.Exec(`UPDATE deliveries SET state='dead' WHERE channel=? AND state IN ('pending','leased')`, ch)
			x, _ := r.RowsAffected()
			n += x
		}
	}
	if e = s.commit(); e != nil {
		return 0, e
	}
	return n, nil
}
func (s *Store) Prune(ctx context.Context, succ, dead time.Duration) (PruneStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if e := s.begin(); e != nil {
		return PruneStats{}, e
	}
	defer s.rollback()
	now := time.Now()
	var out PruneStats
	r, e := s.db.Exec(`UPDATE deliveries SET state='dead' WHERE state='pending' AND event_id IN (SELECT event_id FROM events WHERE expires_at<=?)`, nowMS(now))
	if e != nil {
		return out, e
	}
	r, e = s.db.Exec(`DELETE FROM deliveries WHERE state='succeeded' AND sent_at IS NOT NULL AND sent_at<?`, nowMS(now.Add(-succ)))
	if e != nil {
		return out, e
	}
	x, e := r.RowsAffected()
	if e != nil {
		return out, e
	}
	out.Deliveries += x
	r, e = s.db.Exec(`DELETE FROM deliveries WHERE state='dead' AND created_at<?`, nowMS(now.Add(-dead)))
	if e != nil {
		return out, e
	}
	x, e = r.RowsAffected()
	if e != nil {
		return out, e
	}
	out.Deliveries += x
	r, e = s.db.Exec(`DELETE FROM idempotency_keys WHERE expires_at<=?`, nowMS(now))
	if e != nil {
		return out, e
	}
	x, e = r.RowsAffected()
	if e != nil {
		return out, e
	}
	out.IdempotencyKeys = x
	r, e = s.db.Exec(`DELETE FROM events WHERE expires_at<=? AND NOT EXISTS(SELECT 1 FROM deliveries WHERE deliveries.event_id=events.event_id)`, nowMS(now))
	if e != nil {
		return out, e
	}
	x, e = r.RowsAffected()
	if e != nil {
		return out, e
	}
	out.Events = x
	if e = s.commit(); e != nil {
		return out, e
	}
	_, _ = s.db.Exec(`PRAGMA incremental_vacuum(64)`)
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
	return out, nil
}

func (s *Store) Rekey(ctx context.Context, newCipher *arc.Cipher) (RekeyStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if newCipher == nil {
		return RekeyStats{}, errors.New("nil cipher")
	}
	s.cipherMu.Lock()
	old := s.cipher
	s.cipher = newCipher
	s.cipherMu.Unlock()
	defer func() { s.cipherMu.Lock(); s.cipher = old; s.cipherMu.Unlock() }()
	if e := s.begin(); e != nil {
		return RekeyStats{}, e
	}
	defer s.rollback()
	var out RekeyStats
	rows, e := s.db.Query(`SELECT event_id,payload_enc FROM events`)
	if e != nil {
		return out, e
	}
	type item struct {
		id string
		b  []byte
	}
	items := []item{}
	for rows.Next() {
		var id string
		b := []byte{}
		if e = rows.Scan(&id, &b); e != nil {
			rows.Close()
			return out, e
		}
		need, de := newCipher.NeedsRekey(b)
		if de != nil {
			rows.Close()
			return out, de
		}
		if need {
			p, _, de := newCipher.Decrypt(b, []byte(id+"|events|payload_enc"))
			if de != nil {
				rows.Close()
				return out, de
			}
			nb, de := newCipher.Encrypt(p, []byte(id+"|events|payload_enc"))
			if de != nil {
				rows.Close()
				return out, de
			}
			items = append(items, item{id, nb})
		}
	}
	rows.Close()
	for _, it := range items {
		if _, e = s.db.Exec(`UPDATE events SET payload_enc=? WHERE event_id=?`, it.b, it.id); e != nil {
			return out, e
		}
		out.Events++
	}
	rows, e = s.db.Query(`SELECT delivery_id,event_id,channel,last_error_enc FROM deliveries WHERE last_error_enc IS NOT NULL`)
	if e != nil {
		return out, e
	}
	type deliveryItem struct {
		id   int64
		blob []byte
	}
	deliveryItems := []deliveryItem{}
	for rows.Next() {
		var id int64
		var eid, ch string
		var b []byte
		_ = rows.Scan(&id, &eid, &ch, &b)
		need, de := newCipher.NeedsRekey(b)
		if de != nil {
			rows.Close()
			return out, de
		}
		if need {
			p, _, de := newCipher.Decrypt(b, []byte(eid+"|"+ch+"|deliveries|last_error_enc"))
			if de != nil {
				rows.Close()
				return out, de
			}
			nb, de := newCipher.Encrypt(p, []byte(eid+"|"+ch+"|deliveries|last_error_enc"))
			if de != nil {
				rows.Close()
				return out, de
			}
			deliveryItems = append(deliveryItems, deliveryItem{id: id, blob: nb})
		}
	}
	rows.Close()
	for _, item := range deliveryItems {
		if _, e = s.db.Exec(`UPDATE deliveries SET last_error_enc=? WHERE delivery_id=?`, item.blob, item.id); e != nil {
			return out, e
		}
		out.Deliveries++
	}
	if e = s.commit(); e != nil {
		return out, e
	}
	return out, nil
}

func (s *Store) ListDeliveries(ctx context.Context, f DeliveryFilter) ([]model.Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	q := `SELECT delivery_id,event_id,channel,state,attempt,next_attempt_at,lease_token,lease_until,last_code,created_at,sent_at,last_error_enc FROM deliveries WHERE 1=1`
	args := []any{}
	if f.EventID != "" {
		q += " AND event_id=?"
		args = append(args, f.EventID)
	}
	if f.DeliveryID > 0 {
		q += " AND delivery_id=?"
		args = append(args, f.DeliveryID)
	}
	if f.Channel != "" {
		q += " AND channel=?"
		args = append(args, f.Channel)
	}
	if len(f.States) > 0 {
		parts := make([]string, len(f.States))
		for i, st := range f.States {
			parts[i] = "?"
			args = append(args, string(st))
		}
		q += " AND state IN (" + strings.Join(parts, ",") + ")"
	}
	q += " ORDER BY delivery_id"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, e := s.db.Query(q, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []model.Delivery{}
	for rows.Next() {
		var d model.Delivery
		var st string
		var next, until, created, sent sql.NullInt64
		var tok []byte
		var code sql.NullInt64
		var lastErr []byte
		if e = rows.Scan(&d.DeliveryID, &d.EventID, &d.Channel, &st, &d.Attempt, &next, &tok, &until, &code, &created, &sent, &lastErr); e != nil {
			return nil, e
		}
		d.State = model.DeliveryState(st)
		d.LeaseToken = tok
		d.NextAttemptAt = time.UnixMilli(next.Int64)
		if until.Valid {
			d.LeaseUntil = time.UnixMilli(until.Int64)
		}
		d.LastCode = int(code.Int64)
		d.CreatedAt = time.UnixMilli(created.Int64)
		if sent.Valid {
			d.SentAt = time.UnixMilli(sent.Int64)
		}
		if len(lastErr) > 0 {
			if plain, de := s.decrypt(lastErr, d.EventID+"|"+d.Channel+"|deliveries|last_error_enc"); de == nil {
				d.LastError = string(plain)
			}
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
func (s *Store) GetEventMeta(ctx context.Context, id string) (EventMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	var m EventMeta
	var sev string
	var rec, exp int64
	e := s.db.QueryRow(`SELECT event_id,source,route,severity,fingerprint,payload_bytes,received_at,expires_at FROM events WHERE event_id=?`, id).Scan(&m.EventID, &m.Source, &m.Route, &sev, &m.Fingerprint, &m.PayloadBytes, &rec, &exp)
	if e == sql.ErrNoRows {
		return m, ErrNotFound
	}
	m.Severity = model.Severity(sev)
	m.ReceivedAt = time.UnixMilli(rec)
	m.ExpiresAt = time.UnixMilli(exp)
	return m, e
}
func (s *Store) RetryDelivery(ctx context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	if e := s.begin(); e != nil {
		return e
	}
	defer s.rollback()
	r, e := s.db.Exec(`UPDATE deliveries SET state='pending',next_attempt_at=?,lease_token=NULL,lease_until=NULL WHERE delivery_id=? AND (state='dead' OR (state='leased' AND lease_until<=?))`, nowMS(time.Now()), id, nowMS(time.Now()))
	if e != nil {
		return e
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return s.commit()
}
func (s *Store) ReplayEvent(ctx context.Context, id string, channels []string) error {
	_, err := s.ReplayEventWithID(ctx, id, channels)
	return err
}

func (s *Store) ReplayEventWithID(ctx context.Context, id string, channels []string) (string, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.begin(); e != nil {
		return "", e
	}
	defer s.rollback()
	var source, route, sev string
	var fp, enc []byte
	var received, expires int64
	if e := s.db.QueryRow(`SELECT source,route,severity,fingerprint,payload_enc,received_at,expires_at FROM events WHERE event_id=?`, id).Scan(&source, &route, &sev, &fp, &enc, &received, &expires); e != nil {
		if e == sql.ErrNoRows {
			return "", ErrNotFound
		}
		return "", e
	}
	plain, e := s.decrypt(enc, id+"|events|payload_enc")
	if e != nil {
		return "", e
	}
	var payload model.Payload
	if e = json.Unmarshal(plain, &payload); e != nil {
		return "", e
	}
	if len(channels) == 0 {
		rows, qe := s.db.Query(`SELECT channel FROM deliveries WHERE event_id=? ORDER BY delivery_id`, id)
		if qe != nil {
			return "", qe
		}
		for rows.Next() {
			var ch string
			if qe = rows.Scan(&ch); qe != nil {
				rows.Close()
				return "", qe
			}
			channels = append(channels, ch)
		}
		if qe = rows.Err(); qe != nil {
			rows.Close()
			return "", qe
		}
		rows.Close()
	}
	newID := model.NewEventID()
	now := time.Now()
	newExp := now.Add(24 * time.Hour)
	newEnc, e := s.crypt(plain, newID+"|events|payload_enc")
	if e != nil {
		return "", e
	}
	if _, e = s.db.Exec(`INSERT INTO events(event_id,source,route,severity,fingerprint,payload_enc,payload_bytes,received_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`, newID, source, route, sev, fp, newEnc, len(plain), nowMS(now), nowMS(newExp)); e != nil {
		return "", e
	}
	for _, ch := range channels {
		if ch == "" {
			continue
		}
		if _, e = s.db.Exec(`INSERT OR IGNORE INTO deliveries(event_id,channel,state,next_attempt_at,created_at) VALUES(?,?, 'pending',?,?)`, newID, ch, nowMS(now), nowMS(now)); e != nil {
			return "", e
		}
	}
	if e := s.commit(); e != nil {
		return "", e
	}
	return newID, nil
}

// GetEventWithDeliveries returns a persisted event and its delivery records. Payload is included when includeBody is true.
func (s *Store) GetEventWithDeliveries(ctx context.Context, eventID string, includeBody bool) (model.Event, []model.Delivery, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	var ev model.Event
	var sev string
	var fp, enc []byte
	var pbytes, rec, exp, repeatCount int64
	err := s.db.QueryRow(`SELECT event_id,source,route,severity,fingerprint,payload_enc,payload_bytes,received_at,expires_at,repeat_count FROM events WHERE event_id=?`, eventID).Scan(&ev.EventID, &ev.Source, &ev.Route, &sev, &fp, &enc, &pbytes, &rec, &exp, &repeatCount)
	if err == sql.ErrNoRows {
		return ev, nil, ErrNotFound
	}
	if err != nil {
		return ev, nil, err
	}
	ev.Severity = model.Severity(sev)
	if repeatCount <= 0 {
		repeatCount = 1
	}
	ev.RepeatCount = int(repeatCount)
	ev.Fingerprint = fp
	_ = pbytes
	ev.ReceivedAt = time.UnixMilli(rec)
	ev.ExpiresAt = time.UnixMilli(exp)
	if includeBody {
		plain, e := s.decrypt(enc, eventID+"|events|payload_enc")
		if e != nil {
			return ev, nil, e
		}
		ev.PayloadBytes = plain
		if e = json.Unmarshal(plain, &ev.Payload); e != nil {
			return ev, nil, e
		}
	}
	rows, e := s.db.Query(`SELECT delivery_id,event_id,channel,state,attempt,next_attempt_at,lease_token,lease_until,last_code,created_at,sent_at,last_error_enc FROM deliveries WHERE event_id=? ORDER BY delivery_id`, eventID)
	if e != nil {
		return ev, nil, e
	}
	defer rows.Close()
	var out []model.Delivery
	for rows.Next() {
		var d model.Delivery
		var st string
		var next, until, created, sent sql.NullInt64
		var tok, lastErr []byte
		var code sql.NullInt64
		if e = rows.Scan(&d.DeliveryID, &d.EventID, &d.Channel, &st, &d.Attempt, &next, &tok, &until, &code, &created, &sent, &lastErr); e != nil {
			return ev, nil, e
		}
		d.State = model.DeliveryState(st)
		d.NextAttemptAt = time.UnixMilli(next.Int64)
		d.LeaseToken = tok
		if until.Valid {
			d.LeaseUntil = time.UnixMilli(until.Int64)
		}
		d.LastCode = int(code.Int64)
		d.CreatedAt = time.UnixMilli(created.Int64)
		if sent.Valid {
			d.SentAt = time.UnixMilli(sent.Int64)
		}
		if len(lastErr) > 0 {
			if p, de := s.decrypt(lastErr, eventID+"|"+d.Channel+"|deliveries|last_error_enc"); de == nil {
				d.LastError = string(p)
			}
		}
		out = append(out, d)
	}
	return ev, out, rows.Err()
}

func (s *Store) Stats(ctx context.Context) (StatsResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	var out StatsResult
	out.ByChannel = map[string]map[model.DeliveryState]int64{}
	if e := s.db.QueryRow(`SELECT COALESCE(SUM(page_count*page_size),0) FROM pragma_page_count,pragma_page_size`).Scan(&out.DBBytes); e != nil {
		if x, _ := s.bytesUsed(); x != 0 {
			out.DBBytes = x
		}
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&out.Events)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM deliveries`).Scan(&out.Deliveries)
	rows, e := s.db.Query(`SELECT channel,state,COUNT(*) FROM deliveries GROUP BY channel,state`)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var ch, st string
		var n int64
		_ = rows.Scan(&ch, &st, &n)
		if out.ByChannel[ch] == nil {
			out.ByChannel[ch] = map[model.DeliveryState]int64{}
		}
		out.ByChannel[ch][model.DeliveryState(st)] = n
	}
	var oldest sql.NullInt64
	_ = s.db.QueryRow(`SELECT MIN(next_attempt_at) FROM deliveries WHERE state='pending'`).Scan(&oldest)
	if oldest.Valid {
		out.OldestPendingAge = time.Since(time.UnixMilli(oldest.Int64))
	}
	return out, nil
}
func (s *Store) Ping(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.PingContext(ctx)
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Close()
}

// RawDB is intentionally limited to tests and diagnostics.
func (s *Store) RawDB() *sql.DB { return s.db }
func (s *Store) String() string { return strings.TrimSpace(s.path) }
