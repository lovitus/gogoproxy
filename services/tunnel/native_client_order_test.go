package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xtaci/smux"
	"goproxy/p2p"
	"goproxy/utils"
)

func TestNativeClientPairsDataInControlAcceptOrder(t *testing.T) {
	testNativeClientControlOrder(t, "ordered")
}

func TestNativeClientDiscardsDataAfterIncompleteControl(t *testing.T) {
	testNativeClientControlOrder(t, "incomplete")
}

func TestNativeClientRejectsAmbiguousReuseAcrossRegistrations(t *testing.T) {
	testNativeClientControlOrder(t, "cross-registration")
}

func TestNativeClientWaitsForFreshDiscoveryDespiteQueuedData(t *testing.T) {
	testNativeClientControlOrder(t, "fresh-discovery")
}

func TestInvalidNativeMappingDoesNotBlockOtherMappings(t *testing.T) {
	testNativeClientControlOrder(t, "invalid-mapping")
}

func testNativeClientControlOrder(t *testing.T, mode string) {
	t.Helper()
	const timeout = 12 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()

	listen := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		if err := l.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return l
	}
	listenPair := func() (*net.TCPListener, net.PacketConn) {
		t.Helper()
		for range 100 {
			tcpListener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				continue
			}
			packet, err := net.ListenPacket("udp4", tcpListener.Addr().String())
			if err == nil {
				if err := tcpListener.SetDeadline(deadline); err != nil {
					_ = tcpListener.Close()
					_ = packet.Close()
					t.Fatal(err)
				}
				return tcpListener, packet
			}
			_ = tcpListener.Close()
		}
		t.Fatal("could not reserve a TCP and UDP bridge port pair")
		return nil, nil
	}
	accepted := func(conn *net.TCPConn, err error) *net.TCPConn {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	open := func(session *smux.Session) *smux.Stream {
		t.Helper()
		s, err := session.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := s.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return s
	}
	write := func(w io.Writer, payload []byte) {
		t.Helper()
		if err := utils.WriteFull(w, payload); err != nil {
			t.Fatal(err)
		}
	}
	read := func(r io.Reader, at, want string) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(r, got); err != nil {
			t.Fatalf("%s: %v", at, err)
		}
		if string(got) != want {
			t.Errorf("%s received %q, want %q", at, got, want)
		}
	}

	bridge, bridgeDiscovery := listenPair()
	t.Cleanup(func() { _ = bridge.Close() })
	t.Cleanup(func() {
		if bridgeDiscovery != nil {
			_ = bridgeDiscovery.Close()
		}
	})
	originA, originB, relay := listen(), listen(), listen()
	sessionCount := 1
	if mode == "cross-registration" {
		sessionCount = 2
	}
	client, err := NewClient(ClientConfig{
		BridgeAddr: bridge.Addr().String(), ParentType: "tcp", Key: "order",
		P2P: true, SessionCount: sessionCount, Timeout: timeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		stopped := make(chan struct{})
		go func() { client.Stop(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Error("client shutdown timed out")
		}
	})

	registrations := make(map[int]*smux.Session)
	for range sessionCount {
		raw := accepted(bridge.AcceptTCP())
		reg, err := readRegistration(raw)
		if err != nil || reg.role != clientRole || reg.key != "order" ||
			reg.worker < 1 || reg.worker > sessionCount || registrations[reg.worker] != nil {
			t.Fatalf("client registration = %+v, err = %v", reg, err)
		}
		session, err := smux.Client(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		registrations[reg.worker] = session
		t.Cleanup(func() { _ = session.Close() })
	}
	controls := registrations[1]

	serverID := strings.Repeat("1", 40)
	cache := func(id string) *smux.Session {
		t.Helper()
		peer := directPeerKey{peer: id}
		data, receiver := muxPair(t)
		if err := receiver.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		slot, err := client.peers.acquire(ctx, peer)
		if err != nil {
			t.Fatal(err)
		}
		client.peers.release(slot, client.peers.track(peer, &p2p.MuxSession{Session: receiver}, "", true))
		return data
	}
	expectEOF := func(c net.Conn, label string) {
		t.Helper()
		var buf [1]byte
		if n, err := c.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("%s read %d bytes, %v; want EOF", label, n, err)
		}
	}
	relayBarrier := func(session *smux.Session) {
		t.Helper()
		barrier := open(session)
		if err := writeStreamHeader(barrier, "tcp", relay.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		write(barrier, []byte("?"))
		relayConn := accepted(relay.AcceptTCP())
		read(relayConn, "relay origin", "?")
		write(relayConn, []byte("!"))
		read(barrier, "relay control", "!")
	}
	startDiscovery := func() {
		t.Helper()
		packet := bridgeDiscovery
		bridgeDiscovery = nil
		discovery, err := NewBridge(BridgeConfig{ListenAddr: bridge.Addr().String(), P2P: true})
		if err != nil {
			packet.Close()
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { discovery.serveDiscovery(packet); close(done) }()
		t.Cleanup(func() { _ = packet.Close(); <-done })
	}
	if mode == "cross-registration" {
		// Keep the first real KCP stream active while a second registration
		// presents an anonymous header for a different target.
		startDiscovery()
		first := open(controls)
		if err := writeStreamHeader(first, "p2t", originA.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		mux, sibling, _, err := client.direct.establish(ctx, first, first, true, false, timeout)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mux.Close() })
		_ = sibling.SetDeadline(deadline)
		write(sibling, []byte("first"))
		origin := accepted(originA.AcceptTCP())
		read(origin, "first origin", "first")
		b := open(registrations[2])
		if err := writeStreamHeader(b, "p2t", originB.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		if err := b.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		pending := open(mux.Session)
		expectEOF(pending, "unidentified native stream on another registration")
		expectEOF(b, "unidentified native control")
		write(origin, []byte("return"))
		read(sibling, "first stream after rejected reuse", "return")
		relayBarrier(registrations[2])
		return
	}
	data := cache(serverID)
	if mode == "fresh-discovery" {
		startDiscovery()
		control := open(controls)
		if err := writeStreamHeader(control, "p2t", originB.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		oldStream := open(data)
		write(oldStream, []byte("stale"))
		relayBarrier(controls)
		if err := originB.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if early, err := originB.AcceptTCP(); err == nil {
			defer early.Close()
			_ = early.SetReadDeadline(deadline)
			var buf [5]byte
			n, err := io.ReadFull(early, buf[:])
			t.Fatalf("origin opened before discovery; received %d bytes %q, %v", n, buf[:n], err)
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		_ = originB.SetDeadline(deadline)
		mux, fresh, _, err := client.direct.establish(ctx, control, control, true, false, timeout)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mux.Close() })
		_ = fresh.SetDeadline(deadline)
		write(fresh, []byte("fresh"))
		origin := accepted(originB.AcceptTCP())
		read(origin, "newly discovered target", "fresh")
		write(origin, []byte("reply"))
		read(fresh, "fresh connection", "reply")
		expectEOF(oldStream, "unclaimed stream from older discovery")
		return
	}
	if mode == "invalid-mapping" {
		slow := open(controls)
		if err := writeStreamHeader(slow, "p2t", originA.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		invalid := open(controls)
		if err := writeFields(invalid, nil, "bad-route", "p2t:missing-port", "other"); err != nil {
			t.Fatal(err)
		}
		healthyData := cache("healthy")
		valid := open(controls)
		if err := writeStreamHeader(valid, "p2t", originB.Addr().String(), "healthy"); err != nil {
			t.Fatal(err)
		}
		if err := valid.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		app := open(healthyData)
		write(app, []byte("healthy"))
		origin := accepted(originB.AcceptTCP())
		read(origin, "independent mapping", "healthy")
		write(origin, []byte("reply"))
		read(app, "independent stream", "reply")
		expectEOF(invalid, "bad target for an unrelated mapping")
		return
	}
	var sibling, siblingOrigin net.Conn
	if mode == "incomplete" {
		control := open(controls)
		if err := writeStreamHeader(control, "p2t", relay.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		if err := control.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		sibling = open(data)
		write(sibling, []byte("active"))
		siblingOrigin = accepted(relay.AcceptTCP())
		read(siblingOrigin, "active origin", "active")
	}
	var header bytes.Buffer
	if err := writeFields(&header, nil, strings.Repeat("a", 40), "p2t:"+originA.Addr().String(), serverID); err != nil {
		t.Fatal(err)
	}
	a := open(controls)
	write(a, header.Next(header.Len()-1))
	b := open(controls)

	// A later ordinary relay must work while the first direct header is incomplete.
	if mode == "incomplete" {
		other := cache(strings.Repeat("2", 40))
		unclaimed := open(other)
		orphan := open(data)
		write(orphan, []byte("lost-A"))
		if err := writeStreamHeader(b, "p2t", originB.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		if err := b.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		relayBarrier(controls)
		if err := a.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		expectEOF(a, "explicitly truncated control")
		expectEOF(b, "reuse without a fresh discovery")
		expectEOF(orphan, "unclaimed data stream")
		expectEOF(unclaimed, "unclaimed data on second mapping")
		write(siblingOrigin, []byte("alive"))
		read(sibling, "established sibling", "alive")
		write(sibling, []byte("again"))
		read(siblingOrigin, "established origin", "again")
		recovery := open(controls)
		if err := writeStreamHeader(recovery, "tcp", originB.Addr().String(), serverID); err != nil {
			t.Fatal(err)
		}
		write(recovery, []byte("good-B"))
		recovered := accepted(originB.AcceptTCP())
		read(recovered, "new origin", "good-B")
		write(recovered, []byte("from-B"))
		read(recovery, "recovered relay", "from-B")
		return
	}

	if err := writeFields(b, nil, strings.Repeat("b", 40), "p2t:"+originB.Addr().String(), serverID); err != nil {
		t.Fatal(err)
	}
	if err := b.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	relayBarrier(controls)
	d1 := open(data)
	write(d1, []byte("request-A"))

	// The old client dials B after taking D1. Keep an early connection for
	// the payload checks. A correct client may also preconnect to an origin.
	if err := originB.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	connB, err := originB.AcceptTCP()
	if err == nil {
		connB = accepted(connB, nil)
		t.Log("origin B accepted while A's header was incomplete and only D1 was open")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err := originB.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	write(a, header.Bytes())
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	d2 := open(data)
	write(d2, []byte("request-B"))
	connA := accepted(originA.AcceptTCP())
	if connB == nil {
		connB = accepted(originB.AcceptTCP())
	}
	read(connA, "origin A", "request-A")
	read(connB, "origin B", "request-B")
	write(connB, []byte("origin-B"))
	write(connA, []byte("origin-A"))
	read(d2, "D2", "origin-B")
	read(d1, "D1", "origin-A")
}
