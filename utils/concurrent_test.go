package utils

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentLimiterNeverExceedsLimit(t *testing.T) {
	const limit = int64(7)
	l := NewConcurrentLimiter(limit)
	var acquired atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if l.TryAcquire() {
				acquired.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := acquired.Load(); got != limit {
		t.Fatalf("acquired %d slots, want %d", got, limit)
	}
	if got := l.Current(); got != limit {
		t.Fatalf("current %d, want %d", got, limit)
	}
	for i := int64(0); i < limit; i++ {
		l.Release()
	}
	if got := l.Current(); got != 0 {
		t.Fatalf("current after release = %d", got)
	}
}

func TestKeyedConcurrentLimiterSeparatesKeys(t *testing.T) {
	l := NewKeyedConcurrentLimiter(1)
	a, b := l.Get("a"), l.Get("b")
	if !a.TryAcquire() || a.TryAcquire() {
		t.Fatal("key a did not enforce its independent limit")
	}
	if !b.TryAcquire() {
		t.Fatal("key b unexpectedly shared key a's limit")
	}
}
