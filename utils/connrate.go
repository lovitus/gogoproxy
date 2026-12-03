package utils

import (
	"math"
	"sync"
	"time"
)

type ConnRateLimiter struct {
	mu      sync.Mutex
	limit   int64
	window  time.Time
	current int64
}

type KeyedConnRateLimiter struct {
	mu     sync.Mutex
	second int64
	counts map[string]int64
}

func NewKeyedConnRateLimiter() *KeyedConnRateLimiter {
	return &KeyedConnRateLimiter{}
}

func (l *KeyedConnRateLimiter) Allow(key string, limit int64) bool {
	_, ok := l.AllowWithOrdinal(key, limit)
	return ok
}

// AllowWithOrdinal counts each attempt with a positive limit, including refusals.
// An admitted connection can reuse its position for a second authentication.
func (l *KeyedConnRateLimiter) AllowWithOrdinal(key string, limit int64) (int64, bool) {
	if l == nil || limit <= 0 {
		return 0, true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().Unix()
	if l.counts == nil || l.second != now {
		l.counts = make(map[string]int64)
		l.second = now
	}
	count := l.counts[key]
	if count == math.MaxInt64 {
		return 0, false
	}
	count++
	l.counts[key] = count
	if count > limit {
		return 0, false
	}
	return count, true
}

func NewConnRateLimiter(limit int64) *ConnRateLimiter {
	return &ConnRateLimiter{limit: limit}
}

func (l *ConnRateLimiter) Allow() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit <= 0 {
		return true
	}
	now := time.Now().Truncate(time.Second)
	if l.window.IsZero() || !l.window.Equal(now) {
		l.window = now
		l.current = 0
	}
	if l.current >= l.limit {
		return false
	}
	l.current++
	return true
}

func (l *ConnRateLimiter) SetLimit(limit int64) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.limit = limit
	l.mu.Unlock()
}
