package worker

import (
	"context"
	"errors"
	"fmt"
	"github.com/zaynlee-Z/alert-relay/internal/channel"
	"github.com/zaynlee-Z/alert-relay/internal/config"
	"github.com/zaynlee-Z/alert-relay/internal/model"
	"github.com/zaynlee-Z/alert-relay/internal/policy"
	"github.com/zaynlee-Z/alert-relay/internal/render"
	"github.com/zaynlee-Z/alert-relay/internal/store"
	"math/rand"
	"sync"
	"time"
)

type Pool struct {
	mu       sync.Mutex
	cfg      *config.RuntimeConfig
	st       *store.Store
	senders  map[string]channel.Sender
	breakers *policy.BreakerRegistry
	wake     map[string]chan struct{}
	cancel   context.CancelFunc
	runCtx   context.Context
	wg       sync.WaitGroup
	stopped  bool
	stopDone chan struct{}
	rng      *rand.Rand
}

func NewPool(cfg *config.RuntimeConfig, st *store.Store) (*Pool, error) {
	p := &Pool{cfg: cfg, st: st, senders: map[string]channel.Sender{}, breakers: policy.NewBreakerRegistry(), wake: map[string]chan struct{}{}, rng: rand.New(rand.NewSource(time.Now().UnixNano()))}
	if err := p.configure(cfg); err != nil {
		return nil, err
	}
	return p, nil
}
func New(cfg *config.RuntimeConfig, st *store.Store) (*Pool, error) { return NewPool(cfg, st) }
func (p *Pool) configure(cfg *config.RuntimeConfig) error {
	renderOpts := render.OptionsFromConfig(cfg.Render)
	for name, c := range cfg.Channels {
		switch c.Type {
		case "smtp":
			p.senders[name] = channel.NewSMTPSender(name, c)
			p.senders[name].(*channel.SMTPSender).RenderOpts = renderOpts
		case "telegram":
			p.senders[name] = channel.NewTelegramSender(name, c)
			p.senders[name].(*channel.TelegramSender).RenderOpts = renderOpts
		case "bark":
			p.senders[name] = channel.NewBarkSender(name, c)
			p.senders[name].(*channel.BarkSender).RenderOpts = renderOpts
		case "webhook":
			p.senders[name] = channel.NewWebhookSender(name, c)
		default:
			return errors.New("unknown channel type " + c.Type)
		}
		if p.wake[name] == nil {
			p.wake[name] = make(chan struct{}, 1)
		}
	}
	return nil
}
func (p *Pool) Start() {
	p.mu.Lock()
	if p.cancel != nil {
		p.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.runCtx = ctx
	names := make([]string, 0, len(p.cfg.Channels))
	for n := range p.cfg.Channels {
		names = append(names, n)
	}
	p.mu.Unlock()
	for _, name := range names {
		p.spawn(ctx, name)
	}
	p.wg.Add(1)
	go p.janitor(ctx)
}
func (p *Pool) spawn(ctx context.Context, name string) {
	p.mu.Lock()
	c := p.cfg.Channels[name]
	w := p.wake[name]
	sender := p.senders[name]
	p.mu.Unlock()
	n := c.MaxConcurrency
	if n <= 0 {
		n = 2
	}
	for i := 0; i < n; i++ {
		p.wg.Add(1)
		go p.loop(ctx, name, sender, w, c)
	}
}
func (p *Pool) Wake(ch string) {
	p.mu.Lock()
	w := p.wake[ch]
	p.mu.Unlock()
	if w != nil {
		select {
		case w <- struct{}{}:
		default:
		}
	}
}
func (p *Pool) Notify(ch string) { p.Wake(ch) }
func (p *Pool) BreakerOpen(ch string) bool {
	snap := p.breakers.Snapshot()
	return snap[ch] == policy.BreakerOpen
}
func (p *Pool) BreakerSnapshot() map[string]policy.BreakerState {
	return p.breakers.Snapshot()
}

// SendDirect sends an event immediately through a configured channel without
// creating a queue record. It is used for local administrative diagnostics.
func (p *Pool) SendDirect(ctx context.Context, channelName string, event model.Event) (channel.DeliveryResult, error) {
	p.mu.Lock()
	sender := p.senders[channelName]
	p.mu.Unlock()
	if sender == nil {
		return channel.DeliveryResult{}, fmt.Errorf("unknown channel %q", channelName)
	}
	d := model.Delivery{EventID: event.EventID, Channel: channelName, State: model.DeliveryPending}
	res, err := sender.Send(ctx, event, d)
	p.mu.Lock()
	cc := p.cfg.Channels[channelName]
	p.mu.Unlock()
	if err != nil {
		p.breakers.RecordFailure(channelName, cc.Breaker.FailureThreshold, cc.Breaker.BaseCooldown, cc.Breaker.MaxCooldown)
		return res, err
	}
	p.breakers.RecordSuccess(channelName)
	return res, nil
}
func (p *Pool) loop(ctx context.Context, name string, sender channel.Sender, w <-chan struct{}, cc config.ChannelConfig) {
	defer p.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		if ok, wait := p.breakers.Allow(name); !ok {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-w:
				timer.Stop()
				continue
			case <-timer.C:
				continue
			}
		}
		claimed, err := p.st.ClaimNext(ctx, name, 60*time.Second)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(200 * time.Millisecond):
				continue
			}
		}
		if claimed == nil {
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-w:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		sendCtx := ctx
		if cc.Timeout > 0 {
			var cancel context.CancelFunc
			sendCtx, cancel = context.WithTimeout(ctx, cc.Timeout)
			res, e := sender.Send(sendCtx, claimed.Event, claimed.Delivery)
			cancel()
			p.complete(name, cc, claimed, res, e)
		} else {
			res, e := sender.Send(sendCtx, claimed.Event, claimed.Delivery)
			p.complete(name, cc, claimed, res, e)
		}
	}
}
func (p *Pool) complete(name string, cc config.ChannelConfig, cl *store.ClaimedDelivery, res channel.DeliveryResult, err error) {
	if err == nil {
		_ = p.st.CompleteSuccess(context.Background(), cl.Delivery.DeliveryID, cl.Delivery.LeaseToken, res.Code)
		p.breakers.RecordSuccess(name)
		return
	}
	var se *channel.SendError
	if errors.As(err, &se) {
		if se.Kind == policy.ErrPermanent || cl.Delivery.Attempt >= 10 {
			_ = p.st.CompleteDead(context.Background(), cl.Delivery.DeliveryID, cl.Event.EventID, name, cl.Delivery.LeaseToken, se.Code, se.Error())
			p.breakers.RecordFailure(name, cc.Breaker.FailureThreshold, cc.Breaker.BaseCooldown, cc.Breaker.MaxCooldown)
			return
		}
		next := time.Now().Add(policy.NextBackoff(cl.Delivery.Attempt, time.Second, 15*time.Minute, se.RetryAfter, .3))
		_ = p.st.CompleteRetry(context.Background(), cl.Delivery.DeliveryID, cl.Event.EventID, name, cl.Delivery.LeaseToken, next, se.Code, se.Error())
		p.breakers.RecordFailure(name, cc.Breaker.FailureThreshold, cc.Breaker.BaseCooldown, cc.Breaker.MaxCooldown)
		return
	}
	if cl.Delivery.Attempt >= 10 {
		_ = p.st.CompleteDead(context.Background(), cl.Delivery.DeliveryID, cl.Event.EventID, name, cl.Delivery.LeaseToken, 0, err.Error())
		p.breakers.RecordFailure(name, cc.Breaker.FailureThreshold, cc.Breaker.BaseCooldown, cc.Breaker.MaxCooldown)
		return
	}
	next := time.Now().Add(policy.NextBackoff(cl.Delivery.Attempt, time.Second, 15*time.Minute, 0, .3))
	_ = p.st.CompleteRetry(context.Background(), cl.Delivery.DeliveryID, cl.Event.EventID, name, cl.Delivery.LeaseToken, next, 0, err.Error())
	p.breakers.RecordFailure(name, cc.Breaker.FailureThreshold, cc.Breaker.BaseCooldown, cc.Breaker.MaxCooldown)
}
func (p *Pool) janitor(ctx context.Context) {
	defer p.wg.Done()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.mu.Lock()
			cfg := p.cfg
			p.mu.Unlock()
			if cfg != nil {
				_, _ = p.st.Prune(ctx, cfg.Storage.SucceededRetention, cfg.Storage.DeadRetention)
			}
		}
	}
}
func (p *Pool) Reload(newCfg *config.RuntimeConfig) error {
	p.mu.Lock()
	if p.cancel == nil {
		p.cfg = newCfg
		p.senders = map[string]channel.Sender{}
		p.wake = map[string]chan struct{}{}
		err := p.configure(newCfg)
		p.mu.Unlock()
		return err
	}
	oldCancel := p.cancel
	p.cancel = nil
	p.runCtx = nil
	p.mu.Unlock()
	oldCancel()
	p.wg.Wait()
	p.mu.Lock()
	old := p.cfg
	valid := map[string]bool{}
	for n := range newCfg.Channels {
		valid[n] = true
	}
	p.cfg = newCfg
	p.senders = map[string]channel.Sender{}
	p.wake = map[string]chan struct{}{}
	err := p.configure(newCfg)
	if err != nil {
		p.mu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.runCtx = ctx
	names := make([]string, 0, len(newCfg.Channels))
	for n := range newCfg.Channels {
		names = append(names, n)
	}
	p.mu.Unlock()
	if old != nil {
		_, _ = p.st.MarkRemovedChannelsDead(context.Background(), valid)
	}
	for _, n := range names {
		p.spawn(ctx, n)
	}
	p.wg.Add(1)
	go p.janitor(ctx)
	return nil
}

func (p *Pool) Stop(ctx context.Context) error {
	p.mu.Lock()
	if p.cancel == nil {
		done := p.stopDone
		p.mu.Unlock()
		if done == nil {
			return nil
		}
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	cancel := p.cancel
	p.cancel = nil
	done := make(chan struct{})
	p.stopDone = done
	p.mu.Unlock()
	cancel()
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
