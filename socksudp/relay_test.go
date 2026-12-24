package socksudp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestRelaySeparatesAssociationsByDeclaredUDPPort(t *testing.T) {
	relay, err := Listen("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relay.Serve(ctx) }()

	clients := make([]net.PacketConn, 2)
	for i := range clients {
		clients[i], err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer clients[i].Close()
		prefix := byte('A' + i)
		relay.Register(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000 + i}, clients[i].LocalAddr().String(),
			func(_ context.Context, target string, payload []byte) (string, []byte, error) {
				return target, append([]byte{prefix}, payload...), nil
			})
	}
	header, err := BuildHeader("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	for i, client := range clients {
		packet := append(append([]byte(nil), header...), byte('0'+i))
		if _, err := client.WriteTo(packet, relay.Addr()); err != nil {
			t.Fatal(err)
		}
	}
	for i, client := range clients {
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 128)
		n, _, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		_, payload, err := SplitDatagram(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{byte('A' + i), byte('0' + i)}
		if string(payload) != string(want) {
			t.Fatalf("client %d payload = %q, want %q", i, payload, want)
		}
	}
}

func startLoopbackRelay(t *testing.T, compat bool) *Relay {
	t.Helper()
	relay, err := Listen("127.0.0.1:0", compat)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- relay.Serve(t.Context()) }()
	t.Cleanup(func() {
		_ = relay.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("relay stopped: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("relay workers did not stop")
		}
	})
	return relay
}

func loopbackDatagramPeer(t *testing.T) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func sendRelayPayload(t *testing.T, peer net.PacketConn, relay net.Addr, payload string) {
	t.Helper()
	header, err := BuildHeader("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteTo(append(header, payload...), relay); err != nil {
		t.Fatal(err)
	}
}

func readRelayPayload(t *testing.T, peer net.PacketConn, relay net.Addr, want string) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [128]byte
	n, from, err := peer.ReadFrom(packet[:])
	if err != nil {
		t.Fatal(err)
	}
	target, payload, err := SplitDatagram(packet[:n])
	if err != nil || target != "127.0.0.1:53" || from.String() != relay.String() || string(payload) != want {
		t.Fatalf("reply from %v for %q = %q, %v; want %q", from, target, payload, err, want)
	}
}

func TestRelayRequiresUniqueDatagramOwner(t *testing.T) {
	for _, tc := range []struct {
		name             string
		compat, declared bool
	}{
		{"two undeclared endpoints", false, false},
		{"two identical declarations", false, true},
		{"compat undeclared endpoints", true, false},
		{"compat identical declarations", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay := startLoopbackRelay(t, tc.compat)
			peer, known := loopbackDatagramPeer(t), loopbackDatagramPeer(t)
			forwarded := make(chan string, 2)
			register := func(user, declared string) uint64 {
				t.Helper()
				id := relay.RegisterWithTraffic(peer.LocalAddr(), declared, func(_ context.Context, target string, p []byte) (string, []byte, error) {
					if string(p) == "ambiguous" {
						forwarded <- user
					}
					return target, append([]byte(user+"/"), p...), nil
				}, Traffic{Username: user})
				if id == 0 {
					t.Fatal("registration failed")
				}
				return id
			}
			declared := "0.0.0.0:0"
			if tc.declared {
				declared = peer.LocalAddr().String()
			}
			register("first", declared)
			second := register("second", declared)
			third := register("known", known.LocalAddr().String())
			sendRelayPayload(t, peer, relay.Addr(), "ambiguous")
			sendRelayPayload(t, known, relay.Addr(), "barrier")
			readRelayPayload(t, known, relay.Addr(), "known/barrier")
			select {
			case user := <-forwarded:
				t.Fatalf("ambiguous datagram reached %q's upstream", user)
			case <-time.After(150 * time.Millisecond):
			}
			relay.Unregister(second)
			relay.Unregister(third)
			sendRelayPayload(t, peer, relay.Addr(), "unique")
			readRelayPayload(t, peer, relay.Addr(), "first/unique")
		})
	}
}

func TestRelayLearnsSourcePortForSoleUnseenAssociation(t *testing.T) {
	relay := startLoopbackRelay(t, false)
	peer := loopbackDatagramPeer(t)
	other := loopbackDatagramPeer(t)

	// Mimic goproxy v15.2 `tools -a s5udp`, which passes the remote DNS port in
	// UDP ASSOCIATE instead of its own local UDP port.
	relay.Register(peer.LocalAddr(), "127.0.0.1:5353", func(_ context.Context, target string, p []byte) (string, []byte, error) {
		return target, append([]byte("learned/"), p...), nil
	})

	sendRelayPayload(t, peer, relay.Addr(), "first")
	readRelayPayload(t, peer, relay.Addr(), "learned/first")
	sendRelayPayload(t, peer, relay.Addr(), "second")
	readRelayPayload(t, peer, relay.Addr(), "learned/second")

	// Once the source port is learned, a different port on the same IP must not
	// hijack the association in non-compat mode.
	sendRelayPayload(t, other, relay.Addr(), "hijack")
	_ = other.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var buf [128]byte
	if n, _, err := other.ReadFrom(buf[:]); err == nil {
		t.Fatalf("unexpected reply of %d bytes to different client port", n)
	}
}

func TestRelayPendingDatagramSurvivesIdle(t *testing.T) {
	const idle = 150 * time.Millisecond
	for _, end := range []string{"idle after delivery", "control EOF", "control context canceled"} {
		t.Run(end, func(t *testing.T) {
			relay := startLoopbackRelay(t, false)
			peer := loopbackDatagramPeer(t)
			control, client := net.Pipe()
			defer control.Close()
			defer client.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered, resume := make(chan struct{}), make(chan struct{})
			stopped := make(chan struct{})
			id := relay.Register(peer.LocalAddr(), peer.LocalAddr().String(), func(ctx context.Context, target string, p []byte) (string, []byte, error) {
				if string(p) == "pending" {
					close(entered)
					select {
					case <-ctx.Done():
						close(stopped)
						return "", nil, ctx.Err()
					case <-resume:
					}
				}
				return target, p, nil
			})
			sendRelayPayload(t, peer, relay.Addr(), "pending")
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("pending request did not reach the upstream")
			}
			done := make(chan time.Time, 1)
			go func() {
				relay.WaitControl(ctx, control, id, idle)
				relay.Unregister(id)
				done <- time.Now()
			}()
			sendRelayPayload(t, peer, relay.Addr(), "sibling")
			readRelayPayload(t, peer, relay.Addr(), "sibling")
			select {
			case <-done:
				t.Fatal("idle collection closed an association with an outstanding datagram")
			case <-time.After(2 * idle):
			}
			resumed := time.Now()
			switch end {
			case "control EOF":
				_ = client.Close()
			case "control context canceled":
				cancel()
			default:
				close(resume)
				readRelayPayload(t, peer, relay.Addr(), "pending")
			}
			select {
			case ended := <-done:
				if end == "idle after delivery" && ended.Sub(resumed) < idle {
					t.Fatal("the idle interval did not restart after the last delivery")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("control connection did not finish")
			}
			if end != "idle after delivery" {
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Fatal("pending exchange survived control shutdown")
				}
			}
		})
	}
}

func TestSplitDatagramRejectsFragmentsAndMalformedAddresses(t *testing.T) {
	bad := [][]byte{
		{0, 0, 1, 1, 127, 0, 0, 1, 0, 53},
		{0, 0, 0, 1, 127, 0, 0, 1, 0, 0},
		{0, 0, 0, 1, 127},
		{0, 0, 0, 3, 4, 't', 'e'},
		{0, 0, 0, 9, 0, 0},
	}
	for _, packet := range bad {
		if _, _, err := SplitDatagram(packet); err == nil {
			t.Fatalf("SplitDatagram(%v) accepted invalid packet", packet)
		}
	}
}

func TestBuildHeaderRoundTripIPv4IPv6AndDomain(t *testing.T) {
	for _, target := range []string{"127.0.0.1:53", "[::1]:5353", "example.com:443"} {
		header, err := BuildHeader(target)
		if err != nil {
			t.Fatal(err)
		}
		packet := append(header, []byte("payload")...)
		gotTarget, payload, err := SplitDatagram(packet)
		if err != nil {
			t.Fatal(err)
		}
		if gotTarget != target || string(payload) != "payload" {
			t.Fatalf("target=%q payload=%q, want %q", gotTarget, payload, target)
		}
	}
	if _, err := BuildHeader("example.com:0"); err == nil {
		t.Fatal("BuildHeader accepted target port 0")
	}
}

func TestUnregisterCancelsExchangeAndSuppressesLateResponse(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay := newRelay(server, false, 1)
	defer relay.Close()
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	started := make(chan struct{})
	release := make(chan struct{})
	id := relay.Register(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}, client.LocalAddr().String(),
		func(_ context.Context, target string, payload []byte) (string, []byte, error) {
			close(started)
			<-release
			return target, payload, nil
		})
	if id == 0 {
		t.Fatal("Register failed")
	}
	relay.mu.Lock()
	a := relay.assocs[id]
	relay.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay.exchange(context.Background(), a, client.LocalAddr(), "127.0.0.1:53", []byte("late"))
	}()
	<-started
	relay.Unregister(id)
	close(release)
	<-done

	_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var packet [64]byte
	if _, _, err := client.ReadFrom(packet[:]); err == nil {
		t.Fatal("received a response after association was unregistered")
	}
}

func TestUnregisterCancelsExchangeContext(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay := newRelay(server, false, 1)
	defer relay.Close()
	started := make(chan struct{})
	canceled := make(chan struct{})
	id := relay.Register(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}, "127.0.0.1:50000",
		func(ctx context.Context, _ string, _ []byte) (string, []byte, error) {
			close(started)
			<-ctx.Done()
			close(canceled)
			return "", nil, ctx.Err()
		})
	relay.mu.Lock()
	a := relay.assocs[id]
	relay.mu.Unlock()
	go relay.exchange(context.Background(), a, server.LocalAddr(), "127.0.0.1:53", nil)
	<-started
	relay.Unregister(id)
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("exchange context was not canceled")
	}
}

func TestRelayUsesBoundedExchangeSlots(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan struct{}, 8)
	relay := newRelay(observedIngress{server, seen}, false, 3)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- relay.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = relay.Close()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			t.Errorf("relay stopped: %v", err)
		}
	})
	blocked := make(chan struct{}, 3)
	newClient := func(user string, forward ExchangeFunc) net.PacketConn {
		t.Helper()
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if id := relay.RegisterWithTraffic(conn.LocalAddr(), conn.LocalAddr().String(), forward, Traffic{Username: user}); id == 0 {
			t.Fatal("failed to register client")
		}
		return conn
	}
	waitForCancel := func(ctx context.Context, _ string, _ []byte) (string, []byte, error) {
		blocked <- struct{}{}
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
	first := newClient("slow", waitForCancel)
	anotherLogin := newClient("slow", waitForCancel)
	fast := newClient("fast", func(_ context.Context, target string, packet []byte) (string, []byte, error) {
		return target, packet, nil
	})
	header, err := BuildHeader("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	request := append(header, 'x')
	for i, client := range []net.PacketConn{first, anotherLogin, first, fast} {
		if _, err := client.WriteTo(request, relay.Addr()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-seen: // The reader processes this packet before reading from the next sender.
		case <-time.After(3 * time.Second):
			t.Fatal("relay did not receive packet")
		}
		if i < 2 {
			select {
			case <-blocked:
			case <-time.After(3 * time.Second):
				t.Fatal("first two requests did not reach the slow upstream")
			}
		}
	}
	if err := fast.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var reply [64]byte
	n, from, err := fast.ReadFrom(reply[:])
	if err != nil || from.String() != relay.Addr().String() || string(reply[:n]) != string(request) {
		t.Fatalf("independent client's exchange: %d bytes from %v, error %v", n, from, err)
	}
	select {
	case <-blocked:
		t.Fatal("a third request for the held identity occupied the final worker")
	default:
	}
}

type observedIngress struct {
	net.PacketConn
	seen chan struct{}
}

func (c observedIngress) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.seen <- struct{}{}
	}
	return n, addr, err
}

func FuzzSplitDatagram(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53})
	f.Add([]byte{0, 0, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187})
	f.Add([]byte{0, 0, 1})
	f.Fuzz(func(t *testing.T, packet []byte) {
		_, _, _ = SplitDatagram(packet)
	})
}
