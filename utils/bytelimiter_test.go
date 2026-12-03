package utils

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestKeyedByteRateLimiterReusesBucket(t *testing.T) {
	ks := NewKeyedByteRateLimiter()
	a := ks.Get("client", 1024)
	b := ks.Get("client", 2048)
	if a != b {
		t.Fatal("expected same limiter for key")
	}
}

func TestByteRateIdleDatagramBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bucket := NewByteRateLimiter(64)
		time.Sleep(time.Minute)
		start := time.Now()
		if err := bucket.WaitContext(t.Context(), 192); err != nil {
			t.Fatal(err)
		}
		if got := time.Since(start); got != 2*time.Second {
			t.Fatalf("192-byte datagram after idle took %s, want 2s", got)
		}
	})
}

// Start a request and let it finish or block before the next clock or policy change.
func startByteWait(ctx context.Context, bucket *ByteRateLimiter, size int) <-chan error {
	done := make(chan error, 1)
	go func() { done <- bucket.WaitContext(ctx, size) }()
	synctest.Wait()
	return done
}

func TestByteRateLargeAndSmallDatagramsProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bucket := NewByteRateLimiter(64)
		start := time.Now()
		large := startByteWait(ctx, bucket, 256)
		firstSmall := make(chan time.Time, 1)
		go func() {
			for i := range 12 {
				time.Sleep(time.Second / 2)
				if err := bucket.WaitContext(ctx, 1); err != nil {
					return
				}
				if i == 0 {
					firstSmall <- time.Now()
				}
			}
		}()
		select {
		case err := <-large:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("small datagrams starved the 256-byte datagram")
		}
		if got := time.Since(start); got < 3*time.Second {
			t.Fatalf("256-byte datagram completed after only %s", got)
		}
		select {
		case first := <-firstSmall:
			if !first.Before(time.Now()) {
				t.Fatal("small datagram waited for the entire large datagram")
			}
		default:
			t.Fatal("no small datagram progressed during the large one")
		}
	})
}

func TestByteRateChangesSettleAndWake(t *testing.T) {
	for _, tc := range []struct {
		name          string
		old, next     int64
		size          int
		alreadyQueued bool
		before, after time.Duration
	}{
		{"idle raise", 64, 256, 128, false, time.Second / 2, 375 * time.Millisecond},
		{"idle lower", 256, 64, 64, false, time.Second / 2, 0},
		{"queued raise", 64, 256, 256, true, time.Second / 2, 875 * time.Millisecond},
		{"queued lower", 256, 64, 128, true, time.Second / 4, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				buckets := NewKeyedByteRateLimiter()
				bucket := buckets.Get("member", tc.old)
				bucket.Wait(int(tc.old))
				var done <-chan error
				if tc.alreadyQueued {
					done = startByteWait(t.Context(), bucket, tc.size)
				}
				time.Sleep(tc.before)
				start := time.Now()
				buckets.Get("member", tc.next)
				if !tc.alreadyQueued {
					done = startByteWait(t.Context(), bucket, tc.size)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if got := time.Since(start); got != tc.after {
					t.Fatalf("after rate change waited %s, want %s", got, tc.after)
				}
			})
		})
	}
}

func TestByteRateCancellationReleasesCreditAndTurn(t *testing.T) {
	for _, after := range []time.Duration{250 * time.Millisecond, 1250 * time.Millisecond} {
		t.Run(after.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				bucket := NewByteRateLimiter(64)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				largeCtx, stopLarge := context.WithCancel(ctx)
				defer stopLarge()
				large := startByteWait(largeCtx, bucket, 256)
				queuedCtx, stopQueued := context.WithCancel(ctx)
				queued := startByteWait(queuedCtx, bucket, 64)
				small := startByteWait(ctx, bucket, 64)
				stopQueued()
				if err := <-queued; err != context.Canceled {
					t.Fatalf("canceled queue entry returned %v", err)
				}

				// At 250 ms the large request holds the turn. At 1250 ms it
				// has earned two shares and the small request holds the turn.
				time.Sleep(after)
				synctest.Wait()
				select {
				case err := <-small:
					t.Fatalf("follower finished before cancellation with %v", err)
				default:
				}
				start := time.Now()
				stopLarge()
				if err := <-large; err != context.Canceled {
					t.Fatalf("canceled large request returned %v", err)
				}
				if err := <-small; err != nil || time.Since(start) != 0 {
					t.Fatalf("follower completed after %s with %v", time.Since(start), err)
				}
				bucket.Wait(64)
				if got := time.Since(start); got != time.Second {
					t.Fatalf("next 64 bytes took %s, want 1s after the refund", got)
				}
			})
		})
	}
}

func TestCopyRateLimitedAppliesTotalLimiter(t *testing.T) {
	limiter := NewByteRateLimiter(512)
	writes := &sizedWriter{}
	start := time.Now()
	n, err := copyWithRateLimiter(io.MultiWriter(io.Discard, writes), strings.NewReader(strings.Repeat("x", 1024)), 0, limiter)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1024 {
		t.Fatalf("copied %d", n)
	}
	if time.Since(start) < 900*time.Millisecond {
		t.Fatalf("limiter did not delay enough: %s", time.Since(start))
	}
	if writes.max() > 512 {
		t.Fatalf("single write burst = %d, want at most 512", writes.max())
	}
}

type sizedWriter struct {
	mu    sync.Mutex
	sizes []int
}

func (w *sizedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.sizes = append(w.sizes, len(p))
	w.mu.Unlock()
	return len(p), nil
}

func (w *sizedWriter) max() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	max := 0
	for _, size := range w.sizes {
		if size > max {
			max = size
		}
	}
	return max
}
