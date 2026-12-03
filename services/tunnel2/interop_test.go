package tunnel2

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// These peers speak the application protocol independently of the package.
// They exercise the inferred contract; the release binary is a separate oracle.
func peerPacket(role byte, fields ...string) []byte {
	var packet []byte
	if role != 0 {
		packet = append(packet, role)
	}
	for _, field := range fields {
		packet = binary.LittleEndian.AppendUint64(packet, uint64(len(field)))
		packet = append(packet, field...)
	}
	return packet
}

func peerDatagram(source string, payload []byte) []byte {
	frame := binary.LittleEndian.AppendUint16(nil, uint16(len(source)))
	frame = append(frame, source...)
	frame = binary.LittleEndian.AppendUint16(frame, uint16(len(payload)))
	return append(frame, payload...)
}

func wireWrite(t *testing.T, w io.Writer, data []byte) {
	t.Helper()
	if n, err := w.Write(data); n != len(data) || err != nil {
		t.Fatalf("wrote %d/%d bytes: %v", n, len(data), err)
	}
}

func assertWireBytes(t *testing.T, r io.Reader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read %x, want %x, error %v", got, want, err)
	}
}

func readPeerID(t *testing.T, r io.Reader) string {
	t.Helper()
	assertWireBytes(t, r, []byte{40, 0, 0, 0, 0, 0, 0, 0})
	var raw [40]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		t.Fatal(err)
	}
	id := string(raw[:])
	if _, err := hex.DecodeString(id); err != nil || strings.ToLower(id) != id {
		t.Fatalf("invalid generated ID %q", id)
	}
	return id
}

func requireIdle(t *testing.T, conn net.Conn, d time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(d))
	var b [1]byte
	n, err := conn.Read(b[:])
	if e, ok := err.(net.Error); n != 0 || !ok || !e.Timeout() {
		t.Fatalf("expected an idle connection, received %x, error %v", b[:n], err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
}

func requireClosed(t *testing.T, stream net.Conn) {
	t.Helper()
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	n, err := stream.Read(b[:])
	if n != 0 || err == nil {
		t.Fatalf("connection still readable: %d, %v", n, err)
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatalf("peer remained open: %v", err)
	}
}

func testStream(t *testing.T, conn net.Conn, dial bool) *yamux.Stream {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { _ = conn.Close() })
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	newSession := yamux.Server
	if dial {
		newSession = yamux.Client
	}
	sess, err := newSession(conn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	var stream *yamux.Stream
	if dial {
		stream, err = sess.OpenStream()
	} else {
		stream, err = sess.AcceptStream()
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	return stream
}

func acceptTestStream(t *testing.T, ln *net.TCPListener) *yamux.Stream {
	t.Helper()
	_ = ln.SetDeadline(time.Now().Add(5 * time.Second))
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return testStream(t, raw, false)
}

func startTestBridge(t *testing.T, keys ...string) *Bridge {
	t.Helper()
	b, err := NewBridge(BridgeConfig{ListenAddr: "127.0.0.1:0", LocalType: "tcp", ClientKeys: keys, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	return b
}

func wirePeer(t *testing.T, addr string, packet []byte) *yamux.Stream {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	stream := testStream(t, conn, true)
	wireWrite(t, stream, packet)
	return stream
}

func TestBridgeRoutesOutOfOrderAndReplacesControl(t *testing.T) {
	addr := startTestBridge(t, "str://group-2,group-1").ln.Addr().String()
	control := wirePeer(t, addr, peerPacket(1, "group-2"))
	separate := wirePeer(t, addr, peerPacket(1, "group-1"))
	request := func(id string, first []byte) *yamux.Stream {
		t.Helper()
		return wirePeer(t, addr, append(peerPacket(4, "group-2", id, "tcp:a:9", "server"), first...))
	}
	active := request("active", []byte("before"))
	assertWireBytes(t, control, peerPacket(0, "active", "tcp:a:9", "server"))
	activeData := wirePeer(t, addr, peerPacket(5, "group-2", "active", "server"))
	assertWireBytes(t, activeData, []byte("before"))
	first := []byte{0, '\n', 255, 'A'}
	a := request("A", first)
	noticeA := peerPacket(0, "A", "tcp:a:9", "server")
	assertWireBytes(t, control, noticeA)
	control2 := wirePeer(t, addr, peerPacket(1, "group-2"))
	requireClosed(t, control)
	requireIdle(t, control2, 200*time.Millisecond)
	wireWrite(t, activeData, []byte("after"))
	assertWireBytes(t, active, []byte("after"))
	b := request("B", []byte("B-data"))
	assertWireBytes(t, control2, peerPacket(0, "B", "tcp:a:9", "server"))

	for _, packet := range [][]byte{
		peerPacket(1, "group"),
		peerPacket(4, "group", "A", "tcp:a:9", "server"),
		peerPacket(5, "group", "A", "server"),
		peerPacket(5, "group-1", "A", "server"),
		peerPacket(5, "group-2", "A", "another-server"),
		peerPacket(5, "group-2", "unknown", "server"),
		peerPacket(4, "group-2", "A", "tcp:b:7", "server"),
	} {
		requireClosed(t, wirePeer(t, addr, packet))
	}
	replyB := wirePeer(t, addr, append(peerPacket(5, "group-2", "B", "server"), '\n', 'b'))
	replyA := wirePeer(t, addr, append(peerPacket(5, "group-2", "A", "server"), 0, 'a'))
	assertWireBytes(t, replyB, []byte("B-data"))
	assertWireBytes(t, replyA, first)
	assertWireBytes(t, a, []byte{0, 'a'})
	assertWireBytes(t, b, []byte{'\n', 'b'})
	requireClosed(t, wirePeer(t, addr, peerPacket(5, "group-2", "A", "server")))
	other := wirePeer(t, addr, peerPacket(4, "group-1", "C", "tcp:c:7", "origin"))
	assertWireBytes(t, separate, peerPacket(0, "C", "tcp:c:7", "origin"))
	wirePeer(t, addr, append(peerPacket(5, "group-1", "C", "origin"), 'C'))
	assertWireBytes(t, other, []byte{'C'})
}

func TestBridgeStopReleasesActivePendingAndUnregisteredSessions(t *testing.T) {
	b := startTestBridge(t)
	addr := b.ln.Addr().String()
	ctrl := wirePeer(t, addr, peerPacket(1, "key"))
	pending := wirePeer(t, addr, peerPacket(4, "key", "waiting", "tcp:h:9", "s"))
	assertWireBytes(t, ctrl, peerPacket(0, "waiting", "tcp:h:9", "s"))
	connected := wirePeer(t, addr, peerPacket(4, "key", "active", "tcp:h:9", "s"))
	assertWireBytes(t, ctrl, peerPacket(0, "active", "tcp:h:9", "s"))
	data := wirePeer(t, addr, append(peerPacket(5, "key", "active", "s"), 9))
	assertWireBytes(t, connected, []byte{9})
	unfinished := wirePeer(t, addr, []byte{4, 1})
	offline := wirePeer(t, addr, peerPacket(4, "offline", "waiting", "tcp:h:9", "s"))
	b.Stop()
	for _, conn := range []net.Conn{ctrl, pending, connected, data, unfinished, offline} {
		requireClosed(t, conn)
	}
}

func TestBridgeWaitsForLateControlAndExpiresUnansweredNotice(t *testing.T) {
	const timeout = 500 * time.Millisecond
	b, err := NewBridge(BridgeConfig{ListenAddr: "127.0.0.1:0", LocalType: "tcp", Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	addr := b.ln.Addr().String()
	request := peerPacket(4, "key", "A", "tcp:a:9", "S")
	notice := peerPacket(0, "A", "tcp:a:9", "S")
	data := peerPacket(5, "key", "A", "S")
	expired := wirePeer(t, addr, request)
	requireIdle(t, expired, 2*timeout)
	ctrl := wirePeer(t, addr, peerPacket(1, "key"))
	assertWireBytes(t, ctrl, notice)
	requireClosed(t, expired)
	requireClosed(t, wirePeer(t, addr, data))
	fresh := wirePeer(t, addr, request)
	assertWireBytes(t, ctrl, notice)
	wirePeer(t, addr, append(data, 0xff))
	assertWireBytes(t, fresh, []byte{0xff})
}

func TestV152ClientNoticeAndDataConnection(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client, err := NewClient(ClientConfig{BridgeAddr: ln.Addr().String(), ParentType: "tcp", Key: "group-2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Stop()
	control := acceptTestStream(t, ln)
	assertWireBytes(t, control, peerPacket(1, "group-2"))
	for _, id := range []string{"A", "B"} {
		wireWrite(t, control, peerPacket(0, id, "tcp:"+target.Addr().String(), "origin"))
		data := acceptTestStream(t, ln)
		assertWireBytes(t, data, peerPacket(5, "group-2", id, "origin"))
		_ = target.SetDeadline(time.Now().Add(3 * time.Second))
		conn, err := target.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		wireWrite(t, data, []byte{0, '\n', id[0]})
		if err := data.Close(); err != nil { // yamux FIN on the sending half
			t.Fatal(err)
		}
		body, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(body, []byte{0, '\n', id[0]}) {
			t.Fatalf("target received %x: %v", body, err)
		}
		wireWrite(t, conn, []byte{0xff, id[0]})
		assertWireBytes(t, data, []byte{0xff, id[0]})
		_ = conn.Close()
	}
}

func TestV152ServerRegistrationIDsAndRawData(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	entry := freeTCPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: ln.Addr().String(), ParentType: "tcp", Key: "default",
		Rules: []string{entry + "@[worker-2]127.0.0.1:3210"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	var previousID, serverID string
	for i := 0; i < 2; i++ {
		app, err := net.DialTimeout("tcp", entry, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		_ = app.SetDeadline(time.Now().Add(3 * time.Second))
		payload := []byte{0, '\n', 0xff, byte(i)}
		wireWrite(t, app, payload)
		stream := acceptTestStream(t, ln)
		assertWireBytes(t, stream, peerPacket(4, "worker-2"))
		id := readPeerID(t, stream)
		assertWireBytes(t, stream, peerPacket(0, "tcp:127.0.0.1:3210"))
		origin := readPeerID(t, stream)
		if id == origin || id == previousID || (i > 0 && serverID != origin) {
			t.Fatalf("unexpected request ID %q / server ID %q", id, origin)
		}
		previousID, serverID = id, origin
		assertWireBytes(t, stream, payload)
		reply := []byte(fmt.Sprintf("reply-%d\n", i))
		wireWrite(t, stream, reply)
		assertWireBytes(t, app, reply)
		_ = app.Close()
		_ = stream.Close()
	}
}

func TestV152ServerUDPReplyUsesBoundSource(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	entry := freeUDPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: ln.Addr().String(), ParentType: "tcp", Key: "k",
		Rules: []string{"udp://" + entry + "@127.0.0.1:3210"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	app, err := net.DialTimeout("udp4", entry, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	source := app.LocalAddr().String()
	request := []byte{0, '\n', 0xff}
	wireWrite(t, app, request)
	stream := acceptTestStream(t, ln)
	assertWireBytes(t, stream, peerPacket(4, "k"))
	readPeerID(t, stream)
	assertWireBytes(t, stream, peerPacket(0, "udp:127.0.0.1:3210"))
	readPeerID(t, stream)
	assertWireBytes(t, stream, peerDatagram(source, request))

	reply := bytes.Repeat([]byte{0, 255}, 129)
	frames := append(peerDatagram(other.LocalAddr().String(), nil), peerDatagram(source, reply)...)
	wireWrite(t, stream, frames[:1])
	wireWrite(t, stream, frames[1:])
	_ = app.SetReadDeadline(time.Now().Add(3 * time.Second))
	for _, want := range [][]byte{nil, reply} {
		var buf [512]byte
		n, err := app.Read(buf[:])
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("source received %x, want %x, error %v", buf[:n], want, err)
		}
	}
	requireIdle(t, other, 150*time.Millisecond)
}

func TestUDPRoutePreservesPeerPortBoundariesAndEmptyReplies(t *testing.T) {
	bridge := startTestBridge(t, "k")
	addr := bridge.ln.Addr().String()
	client, err := NewClient(ClientConfig{BridgeAddr: addr, ParentType: "tcp", Key: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Stop()
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	entry := freeUDPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: addr, ParentType: "tcp", Key: "k",
		Rules: []string{"udp://" + entry + "@" + target.LocalAddr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()

	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("udp4", entry, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	a, b := dial(), dial()
	readAtTarget := func(want []byte) *net.UDPAddr {
		t.Helper()
		buf := make([]byte, 65535)
		_ = target.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, from, err := target.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("target received %x, want %x, error %v", buf[:n], want, err)
		}
		return from
	}
	first := bytes.Repeat([]byte{0, '\n', 0xff}, 101)
	wireWrite(t, a, first)
	wireWrite(t, a, nil)
	peerA := readAtTarget(first)
	if next := readAtTarget(nil); next.String() != peerA.String() {
		t.Fatalf("same sender changed UDP port: %v -> %v", peerA, next)
	}
	wireWrite(t, b, []byte("B"))
	peerB := readAtTarget([]byte("B"))
	if peerA.String() == peerB.String() {
		t.Fatal("two senders shared a target socket")
	}
	for _, reply := range []struct {
		peer    *net.UDPAddr
		payload []byte
	}{
		{peerB, []byte("only-B")}, {peerA, nil}, {peerA, []byte("A-again")},
	} {
		if _, err := target.WriteToUDP(reply.payload, reply.peer); err != nil {
			t.Fatal(err)
		}
	}
	for _, record := range []struct {
		conn net.Conn
		want []byte
	}{{a, nil}, {a, []byte("A-again")}, {b, []byte("only-B")}} {
		_ = record.conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		var got [128]byte
		n, err := record.conn.Read(got[:])
		if err != nil || !bytes.Equal(got[:n], record.want) {
			t.Fatalf("source received %x, want %x, error %v", got[:n], record.want, err)
		}
	}
}
