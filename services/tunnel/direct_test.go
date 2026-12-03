package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtaci/smux"
	"goproxy/p2p"
	"goproxy/utils"
)

func muxPair(t *testing.T) (*smux.Session, *smux.Session) {
	t.Helper()
	left, right := net.Pipe()
	client, err := smux.Client(left, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, err := smux.Server(right, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	return client, server
}

func TestNativeHandoffWithSilentBackend(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	bridge, client := muxPair(t)
	data, remote := muxPair(t)
	peers := &directPeers{ctx: ctx}
	defer func() { cancel(); peers.workers.Wait() }()
	s := &Server{cfg: ServerConfig{ServerID: "mapping", Timeout: time.Second}, peers: peers}
	pool := &bridgePool{slots: []bridgeSlot{{session: bridge}}, serverID: s.cfg.ServerID, workers: &peers.workers}
	route := utils.TunnelRoute{ClientKey: "client", TargetAddr: "127.0.0.1:10001", P2P: true}
	key := directPeerKey{peer: route.ClientKey}
	slot, err := peers.acquire(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	peers.release(slot, peers.track(key, &p2p.MuxSession{Session: data}, "", false))
	var entries, backends []net.Conn
	for range 2 {
		conn, err := s.tryP2PConn(ctx, pool, "tcp", route)
		if err != nil {
			t.Fatalf("open same-target TCP stream before a backend reply: %v", err)
		}
		defer conn.Close()
		entries = append(entries, conn)
		control, err := client.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		h, err := readStreamHeader(control)
		control.Close()
		if err != nil || h.protocol != "p2t" || h.target != route.TargetAddr || h.serverID != s.cfg.ServerID {
			t.Fatalf("native control = %+v, %v", h, err)
		}
		stream, err := remote.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		backends = append(backends, stream)
	}
	// A distinct protocol and destination must take the bridge before either
	// silent TCP origin replies. Its first control frame must be the UDP relay.
	udp := route
	udp.TargetAddr = "127.0.0.1:10002"
	conn, err := s.openUDPStream(ctx, pool, udp)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	control, err := client.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	h, err := readStreamHeader(control)
	if err != nil || h.protocol != "udp" || h.target != udp.TargetAddr || h.serverID != s.cfg.ServerID {
		t.Fatalf("ambiguous native handoff sent %+v, %v", h, err)
	}
	entries[0].Close()
	if _, err := backends[1].Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	var reply [6]byte
	_ = entries[1].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(entries[1], reply[:]); err != nil || string(reply[:]) != "second" {
		t.Fatalf("surviving stream = %q, %v", reply, err)
	}
}

func TestNativeEmptyEOFFallsBackWithLiveSibling(t *testing.T) {
	const serverID = "mapping"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	bridge, controls := muxPair(t)
	data, nativePeer := muxPair(t)
	peers := &directPeers{ctx: ctx}
	t.Cleanup(func() { cancel(); peers.workers.Wait() })
	server := &Server{cfg: ServerConfig{ServerID: serverID, Timeout: time.Second}, peers: peers}
	pool := &bridgePool{slots: []bridgeSlot{{session: bridge}}, serverID: serverID, workers: &peers.workers}
	routeA := utils.TunnelRoute{ClientKey: "client", TargetAddr: "127.0.0.1:10001", UDP: true, P2P: true}
	key := directPeerKey{peer: routeA.ClientKey}
	slot, err := peers.acquire(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	peers.release(slot, peers.track(key, &p2p.MuxSession{Session: data}, "", false))

	deadline, _ := ctx.Deadline()
	keep := func(conn net.Conn, err error) net.Conn {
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
	type flow struct{ local, peer net.Conn }
	open := func(route utils.TunnelRoute, wantProtocol string) flow {
		t.Helper()
		local := keep(server.openUDPStream(ctx, pool, route))
		control := keep(controls.AcceptStream())
		h, err := readStreamHeader(control)
		if err != nil {
			t.Fatal(err)
		}
		if h.protocol != wantProtocol || h.target != route.TargetAddr || h.serverID != serverID {
			t.Fatalf("first bridge header = (%q, %q, %q), want (%q, %q, %q)",
				h.protocol, h.target, h.serverID, wantProtocol, route.TargetAddr, serverID)
		}
		if h.protocol == "p2u" {
			_ = control.Close()
			return flow{local: local, peer: keep(nativePeer.AcceptStream())}
		}
		return flow{local: local, peer: control}
	}
	send := func(from, to net.Conn, payload string) {
		t.Helper()
		const source = "127.0.0.1:12000"
		if err := writeDatagram(from, source, []byte(payload)); err != nil {
			t.Fatalf("send %q: %v", payload, err)
		}
		addr, got, err := readDatagram(to)
		if err != nil || addr != source || string(got) != payload {
			t.Fatalf("receive %q: got %q from %q, err %v", payload, got, addr, err)
		}
	}

	sibling := open(routeA, "p2u")
	send(sibling.local, sibling.peer, "to sibling before EOF")
	send(sibling.peer, sibling.local, "from sibling before EOF")
	pending := []flow{open(routeA, "p2u"), open(routeA, "p2u")}
	for i, f := range pending {
		if err := f.peer.Close(); err != nil {
			t.Fatalf("close silent peer %d: %v", i, err)
		}
		var probe [1]byte
		if n, err := f.local.Read(probe[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("silent native stream %d read = (%d, %v), want (0, EOF)", i, n, err)
		}
	}

	// Leave the local streams open so their Close paths cannot decide the route.
	routeB := routeA
	routeB.TargetAddr = "127.0.0.1:10002"
	relay := open(routeB, "udp")
	send(relay.local, relay.peer, "to target B")
	for _, f := range pending {
		if err := f.local.Close(); err != nil {
			t.Fatalf("close finished native stream: %v", err)
		}
	}
	send(sibling.local, sibling.peer, "to sibling after EOF")
	send(sibling.peer, sibling.local, "from sibling after EOF")

	// A later SYN on the same ordered session exposes any stray stream opened for B.
	marker, err := data.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer marker.Close()
	next, err := nativePeer.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.ID() != marker.ID() {
		t.Fatalf("native peer received stream %d before the marker %d", next.ID(), marker.ID())
	}
}

func TestStaleDirectHeaderLeavesNativeStreamQueued(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	controlDial, controls := muxPair(t)
	dataDial, data := muxPair(t)
	peers := &directPeers{ctx: ctx}
	defer func() { cancel(); peers.workers.Wait() }()
	c := &Client{cfg: ClientConfig{Timeout: time.Second}, peers: peers}
	key := directPeerKey{peer: "mapping"}
	slot, err := peers.acquire(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	peers.release(slot, peers.track(key, &p2p.MuxSession{Session: data}, "", true))
	queued, err := dataDial.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer queued.Close()
	if _, err := queued.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	accept := func(id string) (net.Conn, error) {
		t.Helper()
		out, err := controlDial.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		// A cached reuse has no discovery field. The sender has finished
		// this control while keeping the independent data session open.
		if err := out.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		in, err := controls.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		defer in.Close()
		conn, _, err := c.acceptDirect(ctx, in, bufio.NewReader(in), streamHeader{
			id: id, protocol: "p2t", target: "127.0.0.1:10003", serverID: "mapping",
		})
		return conn, err
	}
	stale, err := accept(pairedIDPrefix + strings.Repeat("a", 24) + "00000005")
	if stale != nil {
		stale.Close()
		t.Fatal("a stale control consumed the native stream")
	}
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stale generation rejection = %v", err)
	}
	live, err := accept(strings.Repeat("b", 40))
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	var payload [3]byte
	_ = live.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(live, payload[:]); err != nil || string(payload[:]) != "new" {
		t.Fatalf("native payload = %q, %v", payload, err)
	}
}
