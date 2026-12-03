package utils

import (
	"sync"
	"sync/atomic"
	"time"
)

// ConcurrentLimiter atomically enforces a fixed number of concurrent users.
type ConcurrentLimiter struct {
	limit   int64
	current atomic.Int64
}

func NewConcurrentLimiter(limit int64) *ConcurrentLimiter {
	return &ConcurrentLimiter{limit: limit}
}

// Track counts a connection already admitted under a more specific limit.
// Later calls to TryAcquire see this connection until Release.
func (l *ConcurrentLimiter) Track() {
	if l != nil && l.limit > 0 {
		l.current.Add(1)
	}
}

func (l *ConcurrentLimiter) TryAcquire() bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	for {
		current := l.current.Load()
		if current >= l.limit {
			return false
		}
		if l.current.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

func (l *ConcurrentLimiter) Release() {
	if l == nil || l.limit <= 0 {
		return
	}
	for {
		current := l.current.Load()
		if current == 0 {
			return
		}
		if l.current.CompareAndSwap(current, current-1) {
			return
		}
	}
}

func (l *ConcurrentLimiter) Current() int64 {
	if l == nil {
		return 0
	}
	return l.current.Load()
}

type KeyedConcurrentLimiter struct {
	limit    int64
	mu       sync.Mutex
	limiters map[string]keyedConcurrentEntry
	overflow *ConcurrentLimiter
	checks   uint64
}

type keyedConcurrentEntry struct {
	limiter  *ConcurrentLimiter
	lastUsed int64
}

func NewKeyedConcurrentLimiter(limit int64) *KeyedConcurrentLimiter {
	return &KeyedConcurrentLimiter{limit: limit, limiters: make(map[string]keyedConcurrentEntry)}
}

func (l *KeyedConcurrentLimiter) Get(key string) *ConcurrentLimiter {
	if l == nil {
		return nil
	}
	now := time.Now().UnixNano()
	l.mu.Lock()
	l.checks++
	if l.checks%1024 == 0 {
		cutoff := time.Now().Add(-keyedLimiterIdleTTL).UnixNano()
		for existingKey, entry := range l.limiters {
			if entry.lastUsed < cutoff && entry.limiter.Current() == 0 {
				delete(l.limiters, existingKey)
			}
		}
	}
	if entry, ok := l.limiters[key]; ok {
		entry.lastUsed = now
		l.limiters[key] = entry
		l.mu.Unlock()
		return entry.limiter
	}
	if len(l.limiters) < maxKeyedLimiterEntries {
		limiter := NewConcurrentLimiter(l.limit)
		l.limiters[key] = keyedConcurrentEntry{limiter: limiter, lastUsed: now}
		l.mu.Unlock()
		return limiter
	}
	if l.overflow == nil {
		l.overflow = NewConcurrentLimiter(l.limit)
	}
	limiter := l.overflow
	l.mu.Unlock()
	return limiter
}
