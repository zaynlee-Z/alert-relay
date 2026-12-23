package policy

import (
	"crypto/sha256"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/zaynlee-Z/alert-relay/internal/model"
)

type bucket struct {
	tokens float64
	last   time.Time
}
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	nowFn   func() time.Time
	NowFn   func() time.Time
}

func NewRateLimiter(args ...interface{}) *RateLimiter {
	n := time.Now
	for _, arg := range args {
		if fn, ok := arg.(func() time.Time); ok && fn != nil {
			n = fn
		}
	}
	return &RateLimiter{buckets: make(map[string]*bucket), nowFn: n, NowFn: n}
}

func (r *RateLimiter) Allow(source string, burst int, perMinute float64) (bool, time.Duration) {
	if burst <= 0 || perMinute <= 0 {
		return false, time.Minute
	}
	if r.buckets == nil {
		r.buckets = make(map[string]*bucket)
	}
	nowFn := r.nowFn
	if r.NowFn != nil {
		nowFn = r.NowFn
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.buckets[source]
	if b == nil {
		b = &bucket{tokens: float64(burst), last: now}
		r.buckets[source] = b
	}
	if now.After(b.last) {
		b.tokens = minFloat(float64(burst), b.tokens+now.Sub(b.last).Minutes()*perMinute)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / perMinute * float64(time.Minute))
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return false, wait
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func Fingerprint(source, route string, severity model.Severity, title, body string) []byte {
	norm := func(s string) string {
		return strings.Join(strings.Fields(strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n")), " ")
	}
	h := sha256.New()
	for _, s := range []string{norm(source), norm(route), norm(string(severity)), norm(title), norm(body)} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

type BreakerState string

const (
	BreakerClosed   BreakerState = "closed"
	BreakerOpen     BreakerState = "open"
	BreakerHalfOpen BreakerState = "half_open"
)

type breaker struct {
	state           BreakerState
	failures, opens int
	opened          time.Time
	threshold       int
	base, max       time.Duration
	probe           bool
}
type BreakerRegistry struct {
	mu       sync.Mutex
	breakers map[string]*breaker
	nowFn    func() time.Time
	NowFn    func() time.Time
}

func NewBreakerRegistry(args ...interface{}) *BreakerRegistry {
	n := time.Now
	for _, arg := range args {
		if fn, ok := arg.(func() time.Time); ok && fn != nil {
			n = fn
		}
	}
	return &BreakerRegistry{breakers: make(map[string]*breaker), nowFn: n, NowFn: n}
}
func (r *BreakerRegistry) Allow(channel string) (bool, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.get(channel)
	nowFn := r.nowFn
	if r.NowFn != nil {
		nowFn = r.NowFn
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	if b.state == BreakerOpen {
		cd := cooldown(b)
		elapsed := now.Sub(b.opened)
		if elapsed < cd {
			return false, cd - elapsed
		}
		b.state = BreakerHalfOpen
		b.probe = false
	}
	if b.state == BreakerHalfOpen {
		if b.probe {
			return false, time.Millisecond
		}
		b.probe = true
	}
	return true, 0
}
func (r *BreakerRegistry) RecordSuccess(channel string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.get(channel)
	b.state = BreakerClosed
	b.failures = 0
	b.opens = 0
	b.probe = false
}
func (r *BreakerRegistry) RecordFailure(channel string, threshold int, base, max time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.get(channel)
	b.threshold, b.base, b.max = threshold, base, max
	if b.threshold <= 0 {
		b.threshold = 1
	}
	if b.base <= 0 {
		b.base = time.Second
	}
	if b.max <= 0 {
		b.max = b.base
	}
	if b.state == BreakerHalfOpen {
		b.opens++
		nowFn := r.nowFn
		if r.NowFn != nil {
			nowFn = r.NowFn
		}
		if nowFn == nil {
			nowFn = time.Now
		}
		b.opened = nowFn()
		b.state = BreakerOpen
		b.probe = false
		return
	}
	b.failures++
	if b.failures >= b.threshold {
		b.opens++
		nowFn := r.nowFn
		if r.NowFn != nil {
			nowFn = r.NowFn
		}
		if nowFn == nil {
			nowFn = time.Now
		}
		b.opened = nowFn()
		b.state = BreakerOpen
		b.probe = false
	}
}
func (r *BreakerRegistry) Snapshot() map[string]BreakerState {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]BreakerState, len(r.breakers))
	for k, b := range r.breakers {
		out[k] = b.state
	}
	return out
}
func (r *BreakerRegistry) get(ch string) *breaker {
	if r.breakers == nil {
		r.breakers = make(map[string]*breaker)
	}
	b := r.breakers[ch]
	if b == nil {
		b = &breaker{state: BreakerClosed}
		r.breakers[ch] = b
	}
	return b
}
func cooldown(b *breaker) time.Duration {
	n := b.opens - 1
	d := b.base
	for i := 0; i < n && d < b.max; i++ {
		d *= 2
		if d > b.max {
			d = b.max
		}
	}
	return d
}

type ErrorKind int

const (
	ErrTransient ErrorKind = iota + 1
	ErrPermanent
)

func ClassifyHTTPStatus(code int) ErrorKind {
	if code == 408 || code == 425 || code == 429 || code >= 500 {
		return ErrTransient
	}
	return ErrPermanent
}
func ClassifySMTPCode(code int) ErrorKind {
	if code >= 400 && code < 500 {
		return ErrTransient
	}
	return ErrPermanent
}
func NextBackoff(attempt int, base, cap, retryAfter time.Duration, jitterRatio float64) time.Duration {
	if base <= 0 {
		base = time.Second
	}
	if cap <= 0 {
		cap = base
	}
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt && d < cap; i++ {
		d *= 2
		if d > cap {
			d = cap
		}
	}
	if retryAfter > 0 {
		d = retryAfter
		if d > cap {
			d = cap
		}
	}
	if jitterRatio > 0 {
		d += time.Duration(rand.Float64() * jitterRatio * float64(d))
	}
	if d > cap {
		d = cap
	}
	return d
}
