package tcp

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"goproxy/utils"
)

func TestTCPTotalRateRetainsLiveBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rate = 64
		const idle = 11 * time.Minute
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		buckets := utils.NewKeyedByteRateLimiter()
		listener := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
		key := "port:" + listener.String()
		closeFirst := holdPortRelay(t, ctx, buckets, listener, rate)
		holdPortRelay(t, ctx, buckets, listener, rate)
		original := buckets.Get(key, rate)

		// A change to an indexed key can raise its rate with both relays open.
		checkBudgetTransfer(t, original, rate, 0)
		checkBudgetTransfer(t, buckets.Get(key, 2*rate), rate, time.Second/2)
		buckets.Get(key, rate)
		closeFirst()

		// Spend the refilled budget after the idle period, immediately before
		// another key triggers cleanup. Copying bytes does not look up the key.
		time.Sleep(idle)
		checkBudgetTransfer(t, original, rate, 0)
		sweepPortBudgets(buckets, rate)
		closeNew := holdPortRelay(t, ctx, buckets, listener, rate)
		checkBudgetTransfer(t, buckets.Get(key, rate), rate, time.Second)
		closeNew()

		// Stopping the remaining relay starts its idle interval at shutdown.
		time.Sleep(idle)
		stop()
		synctest.Wait()
		time.Sleep(9 * time.Minute)
		checkBudgetTransfer(t, original, rate, 0)
		sweepPortBudgets(buckets, rate)
		checkBudgetTransfer(t, buckets.Get(key, rate), rate, time.Second)

		// A legacy Get handle alone does not keep an idle entry indexed.
		time.Sleep(idle)
		checkBudgetTransfer(t, original, rate, 0)
		sweepPortBudgets(buckets, rate)
		checkBudgetTransfer(t, buckets.Get(key, rate), rate, 0)
	})
}

func TestTCPTotalRateOverflowRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const capacity, low, high = 65536, 32, 128
		ctx := t.Context()
		buckets := utils.NewKeyedByteRateLimiter()
		cold := buckets.Get("cold", high)
		for i := range capacity {
			buckets.Get(strconv.Itoa(i), high)
		}
		// An unheld key must make room for a full cache of newer idle keys.
		if buckets.Get("cold", high) == cold {
			t.Error("cold idle bucket survived 65536 newer idle keys")
		}

		a, b := &net.TCPAddr{Port: 8080}, &net.TCPAddr{Port: 8081}
		keyA, keyB := "port:"+a.String(), "port:"+b.String()
		closeHigh := holdPortRelay(t, ctx, buckets, a, high)
		fast := buckets.Get(keyA, high)
		closeLow := holdPortRelay(t, ctx, buckets, b, low)
		slow := buckets.Get(keyB, low)
		if fast.Rate() != high || slow.Rate() != low {
			t.Fatalf("active port rates = (%d, %d), want (%d, %d)", fast.Rate(), slow.Rate(), high, low)
		}
		checkBudgetTransfer(t, fast, high, 0)
		checkBudgetTransfer(t, slow, low, 0)

		// Churn the entire idle cache while both live relays retain their buckets.
		for i := range capacity {
			buckets.Get(strconv.Itoa(i), high)
		}
		checkBudgetTransfer(t, buckets.Get(keyA, high), high, time.Second)
		checkBudgetTransfer(t, buckets.Get(keyB, low), low, 0)
		closeLow()
		closeHigh()

		// Both relays just spent their last byte. Reconnecting either port
		// must pick up its own balance at the rate in effect for that port.
		holdPortRelay(t, ctx, buckets, a, high)
		holdPortRelay(t, ctx, buckets, b, low)
		checkBudgetTransfer(t, buckets.Get(keyA, high), high/2, time.Second/2)
		checkBudgetTransfer(t, buckets.Get(keyB, low), low, time.Second/2)
	})
}

type portRateTestConn struct {
	net.Conn
	listener net.Addr
}

func (c portRateTestConn) LocalAddr() net.Addr { return c.listener }

// Keep the TCP-to-UDP relay waiting for its first frame. No UDP peer is
// dialed, so the entire connection lifetime runs on the synctest clock.
func holdPortRelay(t *testing.T, ctx context.Context, buckets *utils.KeyedByteRateLimiter, listener net.Addr, rate int64) func() {
	t.Helper()
	service := &Service{cfg: Config{PortRate: rate}, byteRate: buckets}
	client, relay := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer relay.Close()
		service.relayUDP(ctx, portRateTestConn{relay, listener}, "", "", nil)
	}()
	closeRelay := func() {
		_ = client.Close()
		<-done
	}
	t.Cleanup(closeRelay)
	synctest.Wait()
	return closeRelay
}

func sweepPortBudgets(buckets *utils.KeyedByteRateLimiter, rate int64) {
	for range 1024 {
		buckets.Get("0", rate)
	}
}

func checkBudgetTransfer(t *testing.T, bucket *utils.ByteRateLimiter, size int, want time.Duration) {
	t.Helper()
	start := time.Now()
	n, err := utils.CopyRateLimited(io.Discard, bytes.NewReader(make([]byte, size)), 0, bucket)
	if err != nil || n != int64(size) {
		t.Fatalf("copied %d of %d bytes: %v", n, size, err)
	}
	if got := time.Since(start); got != want {
		t.Errorf("transferring %d bytes took %s, want %s", size, got, want)
	}
}
