package utils

import (
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestConnRateLimiter(t *testing.T) {
	limiter := NewConnRateLimiter(2)
	if !limiter.Allow() || !limiter.Allow() {
		t.Fatal("first two accepts should pass")
	}
	if limiter.Allow() {
		t.Fatal("third accept in same second should be limited")
	}
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)) + 10*time.Millisecond)
	if !limiter.Allow() {
		t.Fatal("new second should reset limiter")
	}
}

func TestKeyedConnRateLimiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limiter := NewKeyedConnRateLimiter()
		keys := []string{"ip:192.0.2.1", "user:member"}
		steps := []struct {
			limit int64
			want  bool
		}{
			{1, true},
			{1, false},
			{2, false},
			{4, true},
		}
		for _, key := range keys {
			if !limiter.Allow(key, 0) || !limiter.Allow(key, -1) {
				t.Fatalf("%s refused an unlimited request", key)
			}
			for i, step := range steps {
				if got := limiter.Allow(key, step.limit); got != step.want {
					t.Errorf("%s attempt %d at limit %d = %t, want %t", key, i+1, step.limit, got, step.want)
				}
			}
		}
		time.Sleep(time.Second)
		for _, key := range keys {
			if !limiter.Allow(key, 1) || limiter.Allow(key, 1) {
				t.Errorf("%s did not get one admission in the next second", key)
			}
		}
	})
}

func TestKeyedConnRateLimiterLastOrdinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limiter := &KeyedConnRateLimiter{
			second: time.Now().Unix(),
			counts: map[string]int64{"admitted": math.MaxInt64 - 1, "refused": math.MaxInt64 - 1},
		}
		if !limiter.Allow("admitted", math.MaxInt64) || limiter.Allow("admitted", math.MaxInt64) {
			t.Fatal("the last representable position should admit exactly once at the maximum limit")
		}
		if limiter.Allow("refused", 1) || limiter.Allow("refused", math.MaxInt64) {
			t.Fatal("a refusal at the last position must exhaust even the maximum limit")
		}
		time.Sleep(time.Second)
		if !limiter.Allow("refused", 1) {
			t.Fatal("a saturated key did not recover in the next second")
		}
	})
}

func TestKeyedConnRateLimiterConcurrentPolicyChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const perWorker = 100
		limits := []int64{1, 10, 1, 10, 1, 10, 1, 10}
		limiter := NewKeyedConnRateLimiter()
		var admitted, atOne atomic.Int64
		var workers sync.WaitGroup
		for _, limit := range limits {
			workers.Go(func() {
				for range perWorker {
					if limiter.Allow("shared", limit) {
						admitted.Add(1)
						if limit == 1 {
							atOne.Add(1)
						}
					}
				}
			})
		}
		workers.Wait()
		// A low-limit worker may consume any of the first ten positions.
		if n := admitted.Load(); n < 1 || n > 10 || atOne.Load() > 1 {
			t.Fatalf("%d admitted including %d at limit 1", admitted.Load(), atOne.Load())
		}
		total := int64(len(limits) * perWorker)
		if limiter.Allow("shared", total) || !limiter.Allow("shared", total+2) {
			t.Fatalf("expected a refusal at position %d and admission at %d", total+1, total+2)
		}
	})
}

func TestKeyedConnRateIndependentIdentities(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limiter := NewKeyedConnRateLimiter()
		for i := range 65536 {
			if !limiter.Allow(strconv.Itoa(i), 1) {
				t.Fatalf("first request for identity %d was refused", i)
			}
		}
		for _, user := range []string{"first", "second"} {
			if !limiter.Allow(user, 1) || limiter.Allow(user, 1) {
				t.Fatalf("%s did not receive its own one-request window", user)
			}
		}
		time.Sleep(time.Second)
		for _, user := range []string{"0", "first", "second"} {
			if !limiter.Allow(user, 1) || limiter.Allow(user, 1) {
				t.Fatalf("identity %s did not start a fresh window", user)
			}
		}
	})
}
