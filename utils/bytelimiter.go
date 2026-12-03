package utils

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/sync/semaphore"
)

type ByteRateLimiter struct {
	turn    *semaphore.Weighted
	mu      sync.Mutex
	rate    int64
	tokens  float64
	last    time.Time
	changed chan struct{}
}

type KeyedByteRateLimiter struct {
	mu     sync.Mutex
	active map[string]*keyedByteLimiterEntry
	idle   *simplelru.LRU[string, *keyedByteLimiterEntry]
}

type keyedByteLimiterEntry struct {
	limiter  *ByteRateLimiter
	lastUsed time.Time
	holders  int
}

const (
	maxKeyedLimiterEntries = 65536
	keyedLimiterIdleTTL    = 10 * time.Minute
)

func NewByteRateLimiter(rate int64) *ByteRateLimiter {
	l := &ByteRateLimiter{rate: rate}
	if rate > 0 {
		l.turn = semaphore.NewWeighted(1)
		l.tokens = float64(rate)
		l.last = time.Now()
	}
	return l
}

func NewKeyedByteRateLimiter() *KeyedByteRateLimiter {
	idle, err := simplelru.NewLRU[string, *keyedByteLimiterEntry](maxKeyedLimiterEntries, nil)
	if err != nil {
		panic(err) // The cache size is a positive constant.
	}
	return &KeyedByteRateLimiter{active: make(map[string]*keyedByteLimiterEntry), idle: idle}
}

// Get looks up a bucket without retaining it across idle cleanup.
func (l *KeyedByteRateLimiter) Get(key string, rate int64) *ByteRateLimiter {
	limiter, _ := l.lookup(key, rate, false)
	return limiter
}

// Acquire retains the bucket through idle cleanup. Its release function is
// idempotent, including when the limit is disabled.
func (l *KeyedByteRateLimiter) Acquire(key string, rate int64) (*ByteRateLimiter, func()) {
	return l.lookup(key, rate, true)
}

func (l *KeyedByteRateLimiter) lookup(key string, rate int64, hold bool) (*ByteRateLimiter, func()) {
	if l == nil || key == "" || rate <= 0 {
		return nil, func() {}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.active[key]
	if entry == nil {
		now := time.Now()
		entry, _ = l.idle.Peek(key)
		if entry == nil || now.Sub(entry.lastUsed) > keyedLimiterIdleTTL {
			entry = &keyedByteLimiterEntry{limiter: NewByteRateLimiter(rate)}
		}
		if hold {
			l.idle.Remove(key)
			l.active[key] = entry
		} else {
			entry.lastUsed = now
			l.idle.Add(key, entry)
		}
	}
	entry.limiter.setRate(rate)
	if !hold {
		return entry.limiter, nil
	}
	entry.holders++
	return entry.limiter, sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		entry.holders--
		if entry.holders == 0 {
			delete(l.active, key)
			entry.lastUsed = time.Now()
			l.idle.Add(key, entry)
		}
	})
}

func (l *ByteRateLimiter) setRate(rate int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rate != rate {
		l.refillLocked()
		l.rate = rate
		l.tokens = min(l.tokens, float64(rate))
		l.wakeLocked()
	}
}

func (l *ByteRateLimiter) refillLocked() {
	now := time.Now()
	rate := float64(l.rate)
	l.tokens = min(rate, l.tokens+now.Sub(l.last).Seconds()*rate)
	l.last = now
}

func (l *ByteRateLimiter) wakeLocked() {
	if l.changed != nil {
		close(l.changed)
		l.changed = nil
	}
}

func (l *ByteRateLimiter) Wait(n int) {
	_ = l.WaitContext(context.Background(), n)
}

// ReserveContext waits for n bytes. Call the idempotent refund if the write fails.
func (l *ByteRateLimiter) ReserveContext(ctx context.Context, n int) (refund func(), err error) {
	if err := l.WaitContext(ctx, n); err != nil {
		return nil, err
	}
	if l == nil || l.turn == nil || n <= 0 {
		return func() {}, nil
	}
	return sync.OnceFunc(func() { l.refund(int64(n)) }), nil
}

func (l *ByteRateLimiter) refund(n int64) {
	if n <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refillLocked()
	l.tokens = min(float64(l.rate), l.tokens+float64(n))
	l.wakeLocked()
}

func (l *ByteRateLimiter) WaitContext(ctx context.Context, n int) error {
	if l == nil || l.turn == nil || n <= 0 {
		return ctx.Err()
	}
	// Earn at most one burst per FIFO turn. An oversized datagram keeps its
	// earned bytes while it queues again, and is released only when fully paid.
	var earned int64
	for earned < int64(n) {
		err := l.turn.Acquire(ctx, 1)
		if err == nil {
			var grant int64
			grant, err = l.takeTurn(ctx, int64(n)-earned)
			earned += grant
			l.turn.Release(1)
		}
		if err != nil {
			l.refund(earned)
			return err
		}
	}
	return nil
}

func (l *ByteRateLimiter) takeTurn(ctx context.Context, remaining int64) (int64, error) {
	for {
		l.mu.Lock()
		if err := ctx.Err(); err != nil {
			l.mu.Unlock()
			return 0, err
		}
		l.refillLocked()
		grant := min(remaining, l.rate)
		if l.tokens >= float64(grant) {
			l.tokens -= float64(grant)
			l.mu.Unlock()
			return grant, nil
		}
		missing := float64(grant) - l.tokens
		delay := time.Duration(math.Ceil(missing / float64(l.rate) * float64(time.Second)))
		if l.changed == nil {
			l.changed = make(chan struct{})
		}
		changed := l.changed
		l.mu.Unlock()

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (l *ByteRateLimiter) Rate() int64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rate
}
