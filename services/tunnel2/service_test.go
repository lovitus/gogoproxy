package tunnel2

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"

	"goproxy/utils"
)

// Constructed from the v15.2 Darwin amd64 call sites, not captured packets.
// The old v3 fixture used a uint16 length and omitted the routing fields.
func TestTunnel2V152Registration(t *testing.T) {
	key := requestKey{key: "k", id: "i", serverID: "s"}
	for _, tc := range []struct {
		name string
		reg  registration
		hex  string
	}{
		{"control", registration{role: 1, requestKey: requestKey{key: "k"}}, "0101000000000000006b"},
		{"server", registration{role: 4, requestKey: key, target: "tcp:h:9"}, "0401000000000000006b01000000000000006907000000000000007463703a683a39010000000000000073"},
		{"client", registration{role: 5, requestKey: key}, "0501000000000000006b010000000000000069010000000000000073"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, err := hex.DecodeString(tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tc.reg.packet(false)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("encoded %x, want %x, error %v", got, want, err)
			}
			input := bytes.NewReader(append(bytes.Clone(want), 0, '\n', 0xff))
			reg, err := readRegistration(iotest.OneByteReader(input))
			if err != nil || reg != tc.reg || input.Len() != 3 {
				t.Fatalf("read %+v, trailing %d, error %v", reg, input.Len(), err)
			}
			for i := range want {
				if _, err := readRegistration(bytes.NewReader(want[:i])); err == nil {
					t.Fatalf("accepted registration truncated at %d", i)
				}
			}
		})
	}
}

func TestTunnel2V152RegistrationLimits(t *testing.T) {
	for _, invalid := range [][]byte{
		{1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{1, 0, 4, 0, 0, 0, 0, 0, 0},
		{1, 1, 0, 'k'},
		[]byte("CLIENT|legacy\n"),
	} {
		if _, err := readRegistration(bytes.NewReader(invalid)); err == nil {
			t.Fatalf("accepted %x", invalid)
		}
	}
	key := string(bytes.Repeat([]byte{'k'}, 1024-9))
	reg := registration{role: 1, requestKey: requestKey{key: key}}
	p, err := reg.packet(false)
	if err != nil || len(p) != 1024 {
		t.Fatalf("1024-byte registration: length %d, error %v", len(p), err)
	}
	reg.key += "k"
	if _, err := reg.packet(false); err == nil {
		t.Fatal("accepted oversized registration")
	}
}

func TestV152UDPFrameBoundaries(t *testing.T) {
	const source = "a:7"
	body := bytes.Repeat([]byte{0, '\n', 0xff, 9}, 64)
	// 256 payload bytes, then an empty datagram and a one-byte datagram.
	want := append([]byte{3, 0, 'a', ':', '7', 0, 1}, body...)
	want = append(want, 3, 0, 'a', ':', '7', 0, 0, 3, 0, 'a', ':', '7', 1, 0, 0xff)
	var out bytes.Buffer
	in := iotest.OneByteReader(bytes.NewReader(want))
	for _, payload := range [][]byte{body, {}, {0xff}} {
		if err := writeDatagram(&out, source, payload, false); err != nil {
			t.Fatal(err)
		}
		from, got, err := readDatagram(in, false)
		if err != nil || from != source || !bytes.Equal(got, payload) {
			t.Fatalf("decoded source %q, payload %x, error %v", from, got, err)
		}
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("unexpected UDP encoding %x", out.Bytes())
	}
	if _, _, err := readDatagram(in, false); err != io.EOF {
		t.Fatalf("end of stream: %v", err)
	}
	if _, _, err := readDatagram(bytes.NewReader(want[:7+255]), false); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated payload: %v", err)
	}
}

func TestTunnel2ConfigurationValidation(t *testing.T) {
	if _, err := NewBridge(BridgeConfig{}); err == nil {
		t.Fatal("expected empty bridge listen address to fail")
	}
	if _, err := NewClient(ClientConfig{}); err == nil {
		t.Fatal("expected empty client bridge address to fail")
	}
	if _, err := NewServer(ServerConfig{BridgeAddr: "127.0.0.1:1"}); err == nil {
		t.Fatal("expected empty server routes to fail")
	}
	if _, err := NewServer(ServerConfig{BridgeAddr: "127.0.0.1:1", Rules: []string{"bad"}}); err == nil {
		t.Fatal("expected invalid server route to fail")
	}
}

func TestTunnel2BridgeStopReleasesListener(t *testing.T) {
	addr := freeTCPAddr(t)
	bridge, err := NewBridge(BridgeConfig{ListenAddr: addr, LocalType: "tcp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	bridge.Stop()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listener was not released by Stop: %v", err)
	}
	_ = ln.Close()
}

func TestTunnel2ClientUsesOneIdleControlConnection(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := NewClient(ClientConfig{BridgeAddr: ln.Addr().String(), ParentType: "tcp", Key: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.Stop()
	control := acceptTestStream(t, ln)
	assertWireBytes(t, control, []byte{1, 4, 0, 0, 0, 0, 0, 0, 0, 'i', 'd', 'l', 'e'})
	_ = ln.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("idle tclient opened another connection")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}

func TestTunnel2ServerStartReportsBindFailureAndRollsBack(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	first := freeTCPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: "127.0.0.1:1",
		Rules: []string{
			first + "@127.0.0.1:80",
			occupied.Addr().String() + "@127.0.0.1:80",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(context.Background()); err == nil {
		t.Fatal("expected occupied route address to fail Start")
	}
	ln, err := net.Listen("tcp", first)
	if err != nil {
		t.Fatalf("first route was not rolled back: %v", err)
	}
	_ = ln.Close()
}

func TestKeySetCommaSeparated(t *testing.T) {
	b, err := NewBridge(BridgeConfig{ListenAddr: "127.0.0.1:0", ClientKeys: []string{"a,b", " c "}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b", "c"} {
		if _, ok := b.keys[key]; !ok {
			t.Fatalf("missing key %q", key)
		}
	}
	if _, err := NewBridge(BridgeConfig{ListenAddr: "127.0.0.1:0", ClientKeys: []string{" "}}); err == nil {
		t.Fatal("empty configured allowlist accepted")
	}
}

func TestUDPRouteThroughBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	defer targetPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = targetPC.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, addr, err := targetPC.ReadFrom(buf)
			if err != nil {
				select {
				case <-ctx.Done():
					return
				default:
					continue
				}
			}
			_, _ = targetPC.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()

	bridgeAddr := freeTCPAddr(t)
	bridge, err := NewBridge(BridgeConfig{
		ListenAddr: bridgeAddr,
		LocalType:  "tcp",
		Timeout:    time.Second,
		ClientKeys: []string{"test-key"},
	})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Stop()

	client, err := NewClient(ClientConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Timeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Stop()

	exposedAddr := freeUDPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Rules:      []string{"udp://" + exposedAddr + "@" + targetPC.LocalAddr().String()},
		Timeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer server.Stop()

	conn, err := net.Dial("udp", exposedAddr)
	if err != nil {
		t.Fatalf("dial exposed UDP: %v", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatalf("write exposed UDP: %v", err)
		}
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err == nil && string(buf[:n]) == "echo:hello" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for UDP response through tunnel2")
}

func TestP2PTCPRouteThroughBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startTCPEcho(t, ctx)
	bridgeAddr := freeTCPAddr(t)
	bridge, err := NewBridge(BridgeConfig{
		ListenAddr: bridgeAddr,
		LocalType:  "tcp",
		Timeout:    2 * time.Second,
		ClientKeys: []string{"test-key"},
		P2P:        true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Stop()

	client, err := NewClient(ClientConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Timeout:    2 * time.Second,
		P2P:        true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Stop()

	exposedAddr := freeTCPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Rules:      []string{"ptcp://" + exposedAddr + "@" + targetAddr},
		Timeout:    2 * time.Second,
		P2P:        true,
		P2POnly:    true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer server.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", exposedAddr, 300*time.Millisecond)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			conn.Close()
			t.Fatalf("write exposed P2P TCP: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		conn.Close()
		if err == nil && string(buf[:n]) == "echo:ping" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for TCP response through tunnel2 P2P")
}

func TestP2PUDPRouteThroughBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startUDPEcho(t, ctx)
	bridgeAddr := freeTCPAddr(t)
	bridge, err := NewBridge(BridgeConfig{
		ListenAddr: bridgeAddr,
		LocalType:  "tcp",
		Timeout:    2 * time.Second,
		ClientKeys: []string{"test-key"},
		P2P:        true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Stop()

	client, err := NewClient(ClientConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Timeout:    2 * time.Second,
		P2P:        true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Stop()

	exposedAddr := freeUDPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Rules:      []string{"pudp://" + exposedAddr + "@" + targetAddr},
		Timeout:    2 * time.Second,
		P2P:        true,
		P2POnly:    true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer server.Stop()

	conn, err := net.Dial("udp", exposedAddr)
	if err != nil {
		t.Fatalf("dial exposed P2P UDP: %v", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatalf("write exposed P2P UDP: %v", err)
		}
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err == nil && string(buf[:n]) == "echo:hello" {
			t.Run("release both punch ports", func(t *testing.T) {
				route, err := utils.ParseTunnelRoute(server.cfg.Rules[0], server.cfg.Key, false)
				if err != nil {
					t.Fatal(err)
				}
				direct, err := server.openP2PConn(ctx, "udp", route)
				if err != nil {
					t.Fatal(err)
				}
				defer direct.Close()
				_ = direct.SetDeadline(time.Now().Add(3 * time.Second))
				if err := utils.WriteUDPFrame(direct, []byte("ports")); err != nil {
					t.Fatal(err)
				}
				got, err := utils.ReadUDPFrame(direct)
				if err != nil || string(got) != "echo:ports" {
					t.Fatalf("second P2P flow received %q, error %v", got, err)
				}
				ports := []net.Addr{direct.LocalAddr(), direct.RemoteAddr()}
				if err := direct.Close(); err != nil {
					t.Fatal(err)
				}
				client.Stop()
				for _, addr := range ports {
					pc, err := net.ListenPacket("udp4", addr.String())
					if err != nil {
						t.Errorf("punch port %s still bound: %v", addr, err)
						continue
					}
					_ = pc.Close()
				}
			})
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for UDP response through tunnel2 P2P")
}

func TestP2PFallsBackWhenClientDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startTCPEcho(t, ctx)
	bridgeAddr := freeTCPAddr(t)
	bridge, err := NewBridge(BridgeConfig{
		ListenAddr: bridgeAddr,
		LocalType:  "tcp",
		Timeout:    time.Second,
		ClientKeys: []string{"test-key"},
		P2P:        true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	if err := bridge.Start(ctx); err != nil {
		t.Fatalf("start bridge: %v", err)
	}
	defer bridge.Stop()

	client, err := NewClient(ClientConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Timeout:    time.Second,
		P2P:        false,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := client.Start(ctx); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer client.Stop()

	exposedAddr := freeTCPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Rules:      []string{"ptcp://" + exposedAddr + "@" + targetAddr},
		Timeout:    time.Second,
		P2P:        true,
		KCPKey:     "p2p-test-key",
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer server.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", exposedAddr, 300*time.Millisecond)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("fallback")); err != nil {
			conn.Close()
			t.Fatalf("write exposed fallback TCP: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		conn.Close()
		if err == nil && string(buf[:n]) == "echo:fallback" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for TCP response through tunnel2 fallback")
}

func startTCPEcho(t *testing.T, ctx context.Context) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target TCP listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				n, err := c.Read(buf)
				if err == nil && n > 0 {
					_, _ = c.Write(append([]byte("echo:"), buf[:n]...))
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startUDPEcho(t *testing.T, ctx context.Context) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target UDP listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				select {
				case <-ctx.Done():
					return
				default:
					continue
				}
			}
			_, _ = pc.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	return pc.LocalAddr().String()
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free TCP addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free UDP addr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}
