package worker

import (
	"context"
	"errors"
	"github.com/zaynlee-Z/alert-relay/internal/channel"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"sync"
	"testing"
	"time"
)

type stubSender struct {
	mu    sync.Mutex
	calls int
	errs  []error
}

func (s *stubSender) Send(ctx context.Context, e model.Event, d model.Delivery) (channel.DeliveryResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if len(s.errs) > 0 {
		er := s.errs[0]
		s.errs = s.errs[1:]
		return channel.DeliveryResult{Code: 500}, er
	}
	return channel.DeliveryResult{Code: 200}, nil
}
func cfg(ch map[string]config.ChannelConfig) *config.RuntimeConfig {
	return &config.RuntimeConfig{Config: config.Config{Channels: ch, Storage: config.StorageConfig{SucceededRetention: time.Hour, DeadRetention: time.Hour}}}
}
func setup(t *testing.T, channels []string) (*Pool, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir()+"/db.sqlite", int64(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]config.ChannelConfig{}
	for _, n := range channels {
		m[n] = config.ChannelConfig{Type: "webhook", MaxConcurrency: 1, Breaker: config.BreakerConfig{FailureThreshold: 2, BaseCooldown: time.Millisecond * 20, MaxCooldown: time.Second}}
	}
	p, err := NewPool(cfg(m), st)
	if err != nil {
		t.Fatal(err)
	}
	return p, st
}
func enqueue(t *testing.T, st *store.Store, channels []string) string {
	t.Helper()
	e := model.NewEventID()
	r, err := st.Enqueue(context.Background(), store.EnqueueInput{EventID: e, Source: "s", Route: "r", Severity: model.SeverityInfo, Fingerprint: []byte(e), Payload: model.Payload{Title: "t", Body: "b"}, Channels: channels})
	if err != nil {
		t.Fatal(err)
	}
	return r.EventID
}

func TestPoolConcurrentDeliveryAndRetry(t *testing.T) {
	p, st := setup(t, []string{"a", "b"})
	defer st.Close()
	sa := &stubSender{}
	sb := &stubSender{errs: []error{&channel.SendError{Kind: policy.ErrTransient, Code: 500, Err: errors.New("x")}, nil}}
	p.senders["a"] = sa
	p.senders["b"] = sb
	id := enqueue(t, st, []string{"a", "b"})
	p.Start()
	defer p.Stop(context.Background())
	p.Wake("a")
	p.Wake("b")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ds, _ := st.ListDeliveries(context.Background(), store.DeliveryFilter{EventID: id})
		ok := true
		for _, d := range ds {
			if d.State != model.DeliverySucceeded {
				ok = false
			}
		}
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("deliveries did not succeed")
}

func TestPoolPermanentDead(t *testing.T) {
	p, st := setup(t, []string{"a"})
	defer st.Close()
	p.senders["a"] = &stubSender{errs: []error{&channel.SendError{Kind: policy.ErrPermanent, Code: 400, Err: errors.New("bad")}}}
	id := enqueue(t, st, []string{"a"})
	p.Start()
	defer p.Stop(context.Background())
	p.Wake("a")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ds, _ := st.ListDeliveries(context.Background(), store.DeliveryFilter{EventID: id})
		if len(ds) > 0 && ds[0].State == model.DeliveryDead {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("not dead")
}

func TestPoolStopAndReload(t *testing.T) {
	p, st := setup(t, []string{"a", "b"})
	defer st.Close()
	p.senders["a"] = &stubSender{}
	p.senders["b"] = &stubSender{}
	p.Start()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Reload(cfg(map[string]config.ChannelConfig{"a": {Type: "webhook", MaxConcurrency: 1}})); err != nil {
		t.Fatal(err)
	}
}

func TestBreakerIsolation(t *testing.T) {
	p, st := setup(t, []string{"a", "b"})
	defer st.Close()
	p.senders["a"] = &stubSender{}
	cc := p.cfg.Channels["b"].Breaker
	p.breakers.RecordFailure("b", cc.FailureThreshold, cc.BaseCooldown, cc.MaxCooldown)
	p.breakers.RecordFailure("b", cc.FailureThreshold, cc.BaseCooldown, cc.MaxCooldown)
	if !p.BreakerOpen("b") {
		t.Fatal("breaker not open")
	}
	if p.BreakerOpen("a") {
		t.Fatal("breaker isolation")
	}
	if _, err := p.SendDirect(context.Background(), "a", eventForWorker()); err != nil {
		t.Fatalf("channel A blocked by B breaker: %v", err)
	}
}
func eventForWorker() model.Event {
	return model.Event{EventID: model.NewEventID(), Source: "s", Payload: model.Payload{Title: "t", Body: "b"}}
}
