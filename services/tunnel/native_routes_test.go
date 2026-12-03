package tunnel

import (
	"context"
	"crypto/aes"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"
	"goproxy/p2p"
	"goproxy/utils"
)

// serveDiscovery only writes a reply for an allowed "hello". Each endpoint
// gets its own UDP port so a probe by the wire peer cannot implicate the server.
type nativeRouteDiscovery struct {
	net.PacketConn
	seen, sealed, late atomic.Bool
}

func (d *nativeRouteDiscovery) WriteTo(reply []byte, addr net.Addr) (int, error) {
	if d.sealed.Load() {
		d.late.Store(true)
		return len(reply), nil
	}
	d.seen.Store(true)
	return d.PacketConn.WriteTo(reply, addr)
}

func (d *nativeRouteDiscovery) listen(t *testing.T, bridge *Bridge, deadline time.Time) string {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := socket.SetReadDeadline(deadline); err != nil {
		_ = socket.Close()
		t.Fatal(err)
	}
	d.PacketConn = socket
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridge.serveDiscovery(d)
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		<-done
	})
	return strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port)
}

func TestNativeRoutesReuseOneDiscoveryWithSilentOrigin(t *testing.T) {
	testNativeRoutesWithSilentOrigins(t, true)
}

func TestNativeRoutesWithTwoSilentOrigins(t *testing.T) {
	testNativeRoutesWithSilentOrigins(t, false)
}

// The wire peer implements the unextended v15.2 handoff: one AcceptStream
// queue per server ID, with no acknowledgement on a reused control stream.
func testNativeRoutesWithSilentOrigins(t *testing.T, singleDiscovery bool) {
	t.Helper()
	const timeout = 5 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	var relays sync.WaitGroup
	defer func() { cancel(); relays.Wait() }()
	deadline, _ := ctx.Deadline()
	startBridge := func(address string) *Bridge {
		t.Helper()
		b, err := NewBridge(BridgeConfig{
			LocalType: "tcp", ListenAddr: address, ClientKeys: []string{"str://routes"}, P2P: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Stop)
		return b
	}
	bridge := startBridge("127.0.0.1:0")
	address := bridge.ln.Addr().String()
	var serverProbe, peerProbe nativeRouteDiscovery
	var serverPort, peerPort string
	if singleDiscovery {
		serverPort = serverProbe.listen(t, bridge, deadline)
		peerPort = peerProbe.listen(t, bridge, deadline)
	}
	register := func() *smux.Session {
		t.Helper()
		raw, err := net.DialTimeout("tcp4", address, timeout)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		if err := writeFields(raw, []byte{clientRole}, "routes-1"); err != nil {
			t.Fatal(err)
		}
		mux, err := smux.Server(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mux.Close() })
		_ = mux.SetDeadline(deadline)
		return mux
	}
	firstRegistration := register()
	controls := firstRegistration
	var key [aes.BlockSize]byte
	rand.Read(key[:])
	keyFile := filepath.Join(t.TempDir(), "direct.key")
	if err := os.WriteFile(keyFile, key[:], 0600); err != nil {
		t.Fatal(err)
	}
	direct, err := newDirectConfig(address, peerPort, "tcp", "", keyFile)
	if err != nil {
		t.Fatal(err)
	}
	listen := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		_ = l.SetDeadline(deadline)
		return l
	}
	const relayIndex = 2
	origins := []*net.TCPListener{listen(), listen(), listen()}
	guards := []*net.TCPListener{listen(), listen(), listen()}
	var entries, rules []string
	for i, g := range guards {
		entry := g.Addr().String()
		entries = append(entries, entry)
		protocol := "ptcp"
		if i == relayIndex {
			protocol = "tcp"
		}
		rules = append(rules, protocol+"://"+entry+"@"+origins[i].Addr().String())
		_ = g.Close()
	}
	server, err := NewServer(ServerConfig{
		BridgeAddr: address, ParentType: "tcp", Key: "routes",
		Rules: rules, P2PKeyFile: keyFile, P2PPort: serverPort, Timeout: timeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Stop)
	readPayload := func(c net.Conn, expected string) {
		t.Helper()
		buf := make([]byte, len(expected))
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != expected {
			t.Fatalf("payload = %q, want %q, err = %v", buf, expected, err)
		}
	}
	dial := func(address string) net.Conn {
		t.Helper()
		c, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(deadline)
		return c
	}
	type flow struct {
		entry, origin net.Conn
		streamHeader
	}
	sessions := make(map[string]*p2p.MuxSession)
	readControl := func(index int) (*smux.Stream, streamHeader) {
		t.Helper()
		control, err := controls.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = control.Close() })
		_ = control.SetDeadline(deadline)
		h, err := readStreamHeader(control)
		if err != nil || h.target != origins[index].Addr().String() {
			t.Fatalf("entry %d received control %+v, %v", index, h, err)
		}
		return control, h
	}
	atOrigin := func(index int, entry, stream net.Conn, h streamHeader, request string) flow {
		t.Helper()
		originLink := dial(h.target)
		relays.Go(func() { utils.RelayContext(ctx, stream, originLink, 0, nil, nil, nil) })
		origin, err := origins[index].Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = origin.Close() })
		_ = origin.SetDeadline(deadline)
		readPayload(origin, request)
		return flow{entry, origin, h}
	}
	openAfterHeader := func(index int, request string, beforeClaim func()) flow {
		t.Helper()
		entry := dial(entries[index])
		if _, err := io.WriteString(entry, request); err != nil {
			t.Fatal(err)
		}
		control, h := readControl(index)
		if beforeClaim != nil {
			if h.protocol != "p2t" || sessions[h.serverID] == nil {
				t.Fatalf("entry %d did not reuse its warmed direct session", index)
			}
			beforeClaim()
		}
		var stream *smux.Stream
		var err error
		switch h.protocol {
		case "p2t":
			if index == relayIndex {
				t.Fatal("ordinary relay route received a direct control")
			}
			if session := sessions[h.serverID]; session != nil {
				// Reading the request at the origin must not send a control FIN
				// back to the server as an artificial receipt for this stream.
				stream, err = session.AcceptStream()
			} else {
				var session *p2p.MuxSession
				session, stream, _, err = direct.establish(ctx, control, control, false, false, timeout)
				if err == nil {
					sessions[h.serverID] = session
					_ = session.SetDeadline(deadline)
					t.Cleanup(func() { _ = session.Close() })
				}
			}
		case "tcp":
			if controls == firstRegistration {
				t.Fatal("expected direct data on the original registration")
			}
			stream = control
		default:
			t.Fatalf("unexpected TCP route protocol %q", h.protocol)
		}
		if err != nil {
			t.Fatalf("entry %d could not establish its data stream: %v (discovery after warm-up: server=%t peer=%t)",
				index, err, serverProbe.late.Load(), peerProbe.late.Load())
		}
		return atOrigin(index, entry, stream, h, request)
	}
	open := func(index int, request string) flow {
		t.Helper()
		return openAfterHeader(index, request, nil)
	}
	reply := func(f flow, message string) {
		t.Helper()
		if _, err := io.WriteString(f.origin, message); err != nil {
			t.Fatal(err)
		}
		readPayload(f.entry, message)
	}
	warm := open(0, "warm")
	reply(warm, "ready")
	if singleDiscovery {
		if !serverProbe.seen.Load() || !peerProbe.seen.Load() {
			t.Fatal("warm-up reached the origin without both discovery endpoints answering")
		}
		serverProbe.sealed.Store(true)
		peerProbe.sealed.Store(true)
		_ = warm.entry.Close()
		_ = warm.origin.Close()
	}
	const requestA, requestB = "request A", "request B"
	if singleDiscovery {
		first := open(0, requestA)
		second := open(1, requestB)
		bridge.Stop()
		reply(second, "reply from B")
		reply(first, "reply from A")
		_ = first.entry.Close()
		var end [1]byte
		if n, err := first.origin.Read(end[:]); n != 0 || err != io.EOF {
			t.Fatalf("origin A after its entry closed: read %d bytes, err %v", n, err)
		}
		_ = first.origin.Close()
		if _, err := io.WriteString(second.entry, "B after A closed"); err != nil {
			t.Fatal(err)
		}
		readPayload(second.origin, "B after A closed")
		reply(second, "B still connected")
		if len(sessions) != 1 || serverProbe.late.Load() || peerProbe.late.Load() {
			t.Fatalf("direct sessions=%d, discovery after warm-up: server=%t peer=%t",
				len(sessions), serverProbe.late.Load(), peerProbe.late.Load())
		}
		return
	}
	// A native handler can be descheduled between its header and AcceptStream.
	// Give B that turn while A's data is pending and check both origins' bytes.
	var second flow
	first := openAfterHeader(0, requestA, func() { second = open(1, requestB) })
	reply(first, "both origins have accepted their own request")
	sibling := open(1, "second again")
	if first.serverID != warm.serverID {
		t.Fatalf("first destination changed its warmed mapping from %q to %q", warm.serverID, first.serverID)
	}
	bridge.Stop()
	reply(sibling, "third reply")
	_ = sibling.entry.Close()
	_ = sibling.origin.Close()
	// A replacement client registration can no longer pair new controls with
	// the old anonymous queues. The established streams still carry traffic.
	oldSession := sessions[first.serverID]
	clear(sessions)
	bridge = startBridge(address)
	controls = register()
	// The plain route shares the server's single registration with the main
	// direct route. Its round trip proves the replacement is already in use.
	barrier := open(relayIndex, "new control")
	if barrier.serverID != first.serverID {
		t.Fatalf("ordinary relay registered mapping %q, want main mapping %q", barrier.serverID, first.serverID)
	}
	reply(barrier, "relay ready")
	// End the first fresh discovery before a data session exists. Observe
	// the fallback for this request before issuing the next one.
	requireFresh := func(h streamHeader) {
		t.Helper()
		if h.protocol != "p2t" || h.serverID == first.serverID || h.serverID == second.serverID {
			t.Fatalf("replacement used %s mapping %q, want direct discovery separate from %q and %q",
				h.protocol, h.serverID, first.serverID, second.serverID)
		}
	}
	declined := dial(entries[0])
	if _, err := io.WriteString(declined, "declined discovery"); err != nil {
		t.Fatal(err)
	}
	setup, header := readControl(0)
	requireFresh(header)
	declinedID := header.serverID
	mapped, err := readField(setup)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := net.SplitHostPort(mapped); err != nil {
		t.Fatalf("new discovery endpoint %q: %v", mapped, err)
	}
	_ = setup.Close()
	fallback, header := readControl(0)
	if header.protocol != "tcp" || header.serverID != first.serverID {
		t.Fatalf("declined discovery fallback = %+v", header)
	}
	endRequest := func(f flow) {
		t.Helper()
		if err := utils.CloseWrite(f.entry); err != nil {
			t.Fatal(err)
		}
		var extra [1]byte
		if n, err := f.origin.Read(extra[:]); n != 0 || err != io.EOF {
			t.Fatalf("target %s after the full request: read %d bytes (%x), err %v, want EOF",
				f.target, n, extra[:n], err)
		}
	}
	relayed := atOrigin(0, declined, fallback, header, "declined discovery")
	endRequest(relayed)
	reply(relayed, "relay after decline")
	_ = relayed.origin.Close()
	_ = declined.Close()
	reconnected := open(0, "after bridge restart")
	requireFresh(reconnected.streamHeader)
	if reconnected.serverID == declinedID {
		t.Fatalf("a new discovery reused the declined mapping %q", declinedID)
	}
	reused := open(0, "same target on the replacement")
	if reused.protocol != "p2t" || reused.serverID != reconnected.serverID {
		t.Fatalf("next direct request used %s mapping %q, want %q", reused.protocol, reused.serverID, reconnected.serverID)
	}
	reconnectedB := open(1, "B after bridge restart")
	requireFresh(reconnectedB.streamHeader)
	if reconnectedB.serverID == reconnected.serverID || reconnectedB.serverID == declinedID {
		t.Fatalf("B recovered on A's mapping %q", reconnectedB.serverID)
	}
	bridge.Stop()
	for _, f := range []flow{first, second, reconnected, reused, reconnectedB} {
		endRequest(f)
	}
	reply(reconnectedB, "new reply from B")
	reply(reconnected, "new request reached the origin")
	reply(reused, "reply on the reused direct session")
	reply(second, "second reply")
	reply(first, "first reply")
	if err := oldSession.SetDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if stray, err := oldSession.AcceptStream(); err != smux.ErrTimeout {
		if stray != nil {
			_ = stray.Close()
		}
		t.Fatalf("old session accepted an unclaimed stream or closed with a live sibling: %v", err)
	}
}
