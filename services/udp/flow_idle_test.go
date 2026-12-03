package udp

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"goproxy/utils"
)

func TestSlowPendingUploadSurvivesIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		proxy, origin := net.Pipe()
		defer origin.Close()
		input := make(chan []byte, 1)
		replies := make(chan string, 2)
		finished := make(chan int64, 1)
		stopped := make(chan error, 1)
		read := func() (int, []byte, error) {
			select {
			case next := <-input:
				return 1, next, nil
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			}
		}
		go func() {
			stopped <- ServeFlows(ctx, 0, read, func(context.Context, int) (*Flow, error) {
				return &Flow{
					Peer: proxy, Total: utils.NewByteRateLimiter(100),
					Reply:    func(b []byte) error { replies <- string(b); return nil },
					AddBytes: func(int64) {}, Finish: func(n int64) { finished <- n },
				}, nil
			})
		}()
		request := bytes.Repeat([]byte("d"), 30000)
		input <- request
		synctest.Wait()
		// The response to an earlier request must not re-arm the idle timer
		// while the new datagram is still waiting for bandwidth.
		time.Sleep(time.Minute)
		if _, err := origin.Write([]byte("a")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(request))
		if err := origin.SetReadDeadline(time.Now().Add(5 * time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(origin, got); err != nil || !bytes.Equal(got, request) {
			t.Fatalf("origin did not receive the complete shaped datagram: %v", err)
		}
		if reply := <-replies; reply != "a" {
			t.Fatalf("received %q from the upstream", reply)
		}
		if _, err := origin.Write([]byte("b")); err != nil {
			t.Fatal(err)
		}
		if reply := <-replies; reply != "b" {
			t.Fatalf("received %q after the shaped upload", reply)
		}
		synctest.Wait()
		idleFrom := time.Now()
		select {
		case n := <-finished:
			if n != int64(len(request)+2) || time.Since(idleFrom) != flowIdleTimeout {
				t.Fatalf("flow finished with %d bytes after %s idle", n, time.Since(idleFrom))
			}
		case <-time.After(flowIdleTimeout + time.Second):
			t.Fatal("flow remained open after the final idle interval")
		}
		cancel()
		<-stopped
	})
}
