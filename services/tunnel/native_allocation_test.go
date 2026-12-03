package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
	"goproxy/p2p"
	"goproxy/utils"
)

// Deliver the control header to the real smux reader but hold its local
// write completion. The data transport can still send its own frames.
type heldNativeHeader struct {
	net.Conn
	target []byte
	armed  <-chan struct{}
	held   chan struct{}
	resume <-chan struct{}
	ctx    context.Context
}

func (c heldNativeHeader) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == nil && bytes.Contains(p[:n], c.target) {
		select {
		case <-c.armed:
			close(c.held)
			select {
			case <-c.resume:
			case <-c.ctx.Done():
				return n, c.ctx.Err()
			}
		default:
		}
	}
	return n, err
}

func TestNativeAllocationSurvivesLastUnconfirmedClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	deadline, _ := ctx.Deadline()
	route := utils.TunnelRoute{ClientKey: "client", TargetAddr: "127.0.0.1:10001", P2P: true}
	armed := make(chan struct{}, 1)
	held, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	left, right := net.Pipe()
	t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
	_ = left.SetDeadline(deadline)
	_ = right.SetDeadline(deadline)
	registration, err := smux.Client(heldNativeHeader{
		Conn: left, target: []byte(route.TargetAddr), armed: armed, held: held, resume: release, ctx: ctx,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registration.Close() })
	controls, err := smux.Server(right, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = controls.Close() })
	_ = controls.SetDeadline(deadline)
	data, remote := muxPair(t)
	_ = remote.SetDeadline(deadline)
	peers := &directPeers{ctx: ctx}
	var opener sync.WaitGroup
	defer func() { resume(); cancel(); opener.Wait(); peers.workers.Wait() }()
	server := &Server{cfg: ServerConfig{ServerID: "mapping", P2POnly: true, Timeout: 8 * time.Second}, peers: peers}
	pool := &bridgePool{serverID: server.cfg.ServerID, workers: &peers.workers, slots: []bridgeSlot{{session: registration}}}
	key := directPeerKey{peer: route.ClientKey}
	slot, err := peers.acquire(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	link := peers.track(key, &p2p.MuxSession{Session: data}, "", false)
	link.registration = registration
	peers.release(slot, link)

	keep := func(c net.Conn, err error) net.Conn {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return c
	}
	readHeader := func() {
		t.Helper()
		control := keep(controls.AcceptStream())
		h, err := readStreamHeader(control)
		if err != nil || h.protocol != "p2t" || h.target != route.TargetAddr || h.serverID != pool.serverID {
			t.Fatalf("direct control = %+v, err %v", h, err)
		}
	}
	send := func(from, to net.Conn, payload string) {
		t.Helper()
		if err := utils.WriteFull(from, []byte(payload)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(to, buf); err != nil || string(buf) != payload {
			t.Fatalf("received %q, want %q, err %v", buf, payload, err)
		}
	}
	open := func() (net.Conn, error) { return server.tryP2PConn(ctx, pool, "tcp", route) }
	first := keep(open())
	readHeader()
	send(first, keep(remote.AcceptStream()), "first request")

	armed <- struct{}{}
	type result struct {
		conn net.Conn
		err  error
	}
	opened := make(chan result, 1)
	opener.Go(func() {
		conn, err := open()
		opened <- result{conn, err}
	})
	readHeader()
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("second control write did not reach the barrier", ctx.Err())
	}
	// Both controls arrived. The first stream got no reply and the second
	// header write cannot return until we let it. Close only the first flow.
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	resume()
	var second net.Conn
	select {
	case r := <-opened:
		second = keep(r.conn, r.err)
	case <-ctx.Done():
		t.Fatal("admitted second allocation did not finish", ctx.Err())
	}
	secondPeer := keep(remote.AcceptStream())
	send(second, secondPeer, "second request")
	send(secondPeer, second, "second reply")

	other := route
	other.TargetAddr = "127.0.0.1:10002"
	unexpected, err := server.tryP2PConn(ctx, pool, "tcp", other)
	if unexpected != nil {
		_ = unexpected.Close()
		t.Fatal("retired fixed mapping admitted another destination")
	}
	if !errors.Is(err, errNativeHandoff) {
		t.Fatalf("other destination on retired fixed mapping: %v", err)
	}
	_ = second.Close()
	select {
	case <-data.CloseChan():
	case <-ctx.Done():
		t.Fatal("retired data session stayed open after the final stream closed", ctx.Err())
	}
}
