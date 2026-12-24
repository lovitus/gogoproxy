package tunnel

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/smux"
	"goproxy/services/tunnel2"
)

func TestRewriteHTTPHostPreservesBodyBytesReadWithHeader(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	original := []byte("POST /upload HTTP/1.1\r\nHost: old.example\r\nContent-Length: 4\r\n\r\nBODY")
	go func() { _, _ = client.Write(original) }()
	rewritten := rewriteHTTPHostConn(server, "new.example")
	buf := make([]byte, 4096)
	n, err := rewritten.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(buf[:n])
	if !strings.Contains(got, "\r\nHost: new.example\r\n") {
		t.Fatalf("rewritten request has wrong Host: %q", got)
	}
	if !strings.HasSuffix(got, "\r\n\r\nBODY") {
		t.Fatalf("request body was not preserved: %q", got)
	}
}

func TestRewriteHTTPHostSlowFirstHeader(t *testing.T) {
	const start = "GET /slow HTTP/1.1\r\nHost: pub"
	const end = "lic.example\r\n\r\nGET /next HTTP/1.1\r\nHost: public.example\r\n\r\n"
	type fragment struct {
		after time.Duration
		data  string
	}
	for _, tc := range []struct {
		name  string
		parts []fragment
	}{
		{"preconnect", []fragment{{time.Second, start + end}}},
		{"partial-header", []fragment{{0, start}, {time.Second, end}}},
		{"progressing-line", []fragment{{0, "GE"}, {300 * time.Millisecond, "T /slow "}, {300 * time.Millisecond, "HTTP/1.1\r\nHost: pub" + end}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, client := net.Pipe()
				defer server.Close()
				defer client.Close()
				done := make(chan error, 1)
				go func() {
					for _, part := range tc.parts {
						time.Sleep(part.after)
						if _, err := io.WriteString(client, part.data); err != nil {
							done <- err
							return
						}
					}
					done <- nil
				}()
				rewritten := rewriteHTTPHostConn(server, "new.example")
				defer rewritten.Close()
				if err := rewritten.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				r := bufio.NewReader(rewritten)
				for _, path := range []string{"/slow", "/next"} {
					req, err := http.ReadRequest(r)
					if err != nil {
						t.Fatal(err)
					}
					if req.URL.Path != path || req.Host != "new.example" {
						t.Fatalf("backend received %s Host %q, want %s Host new.example", req.URL.Path, req.Host, path)
					}
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestHTTPHostThroughTunnel(t *testing.T) {
	const host = "backend.example:8080"
	const timeout = 5 * time.Second
	for _, family := range []string{"mux", "multi"} {
		t.Run(family, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			origin, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			start := func(s interface {
				Start(context.Context) error
				Stop()
			}, err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Start(ctx); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(s.Stop)
			}
			bridge := freeTCPAddr(t)
			if family == "mux" {
				start(NewBridge(BridgeConfig{ListenAddr: bridge, LocalType: "tcp", Timeout: timeout}))
				start(NewClient(ClientConfig{BridgeAddr: bridge, ParentType: "tcp", Timeout: timeout}))
			} else {
				start(tunnel2.NewBridge(tunnel2.BridgeConfig{ListenAddr: bridge, LocalType: "tcp", Timeout: timeout}))
				start(tunnel2.NewClient(tunnel2.ClientConfig{BridgeAddr: bridge, ParentType: "tcp", Timeout: timeout}))
			}
			entry := freeTCPAddr(t)
			_, port, err := net.SplitHostPort(entry)
			if err != nil {
				t.Fatal(err)
			}
			routes := []string{"tcp://" + entry + "@" + origin.Addr().String()}
			hosts := []string{host + "@" + port}
			if family == "mux" {
				start(NewServer(ServerConfig{BridgeAddr: bridge, ParentType: "tcp", Rules: routes, HTTPHosts: hosts, Timeout: timeout}))
			} else {
				start(tunnel2.NewServer(tunnel2.ServerConfig{BridgeAddr: bridge, ParentType: "tcp", Rules: routes, HTTPHosts: hosts, Timeout: timeout}))
			}
			public, err := net.DialTimeout("tcp4", entry, timeout)
			if err != nil {
				t.Fatal(err)
			}
			defer public.Close()
			until := time.Now().Add(timeout)
			if err := public.SetDeadline(until); err != nil {
				t.Fatal(err)
			}
			if err := origin.(*net.TCPListener).SetDeadline(until); err != nil {
				t.Fatal(err)
			}
			// No request bytes have been sent. Accept is the preconnect barrier;
			// the old synchronous classifier only opened this route after timeout.
			backend, err := origin.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			if err := backend.SetDeadline(until); err != nil {
				t.Fatal(err)
			}
			in := bufio.NewReader(backend)
			clientIP := public.LocalAddr().(*net.TCPAddr).IP.String()
			request := func(method, path string) *http.Request {
				t.Helper()
				req, err := http.ReadRequest(in)
				if err != nil {
					t.Fatal(err)
				}
				if req.Method != method || req.URL.Path != path || req.Host != host {
					t.Fatalf("origin received %s %s Host %q, want %s %s Host %q", req.Method, req.URL.Path, req.Host, method, path, host)
				}
				for _, field := range []string{"X-Real-IP", "X-Forwarded-For"} {
					if got := req.Header.Values(field); len(got) != 1 || got[0] != clientIP {
						t.Fatalf("%s = %q, want [%s]", field, got, clientIP)
					}
				}
				return req
			}
			write := func(conn net.Conn, data string) {
				t.Helper()
				if _, err := io.WriteString(conn, data); err != nil {
					t.Fatal(err)
				}
			}
			read := func(r io.Reader, want string) {
				t.Helper()
				buf := make([]byte, len(want))
				if n, err := io.ReadFull(r, buf); err != nil || string(buf) != want {
					t.Fatalf("read %q, %v; want %q", buf[:n], err, want)
				}
			}
			write(public, "POST /upload HTTP/1.1\r\nHost: public.example\r\nContent-Length: 6\r\n\r\nUP")
			post := request("POST", "/upload")
			read(post.Body, "UP")
			const success = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
			write(backend, success)
			read(public, success)
			write(public, "LOADGET /again HTTP/1.1\r\nHost: public.example\r\n\r\n")
			read(post.Body, "LOAD")
			if err := post.Body.Close(); err != nil {
				t.Fatal(err)
			}
			request("GET", "/again")
			const last = "HTTP/1.1 204 No Content\r\n\r\n"
			write(backend, last)
			read(public, last)
			write(public, "GET /pending HTTP/1.1\r\nHost: partial")
			cancel()
			if n, err := public.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("public connection after shutdown with incomplete head: read %d, %v", n, err)
			}
		})
	}
}

func TestParseHTTPHostRules(t *testing.T) {
	got := parseHTTPHostRules([]string{"example.com:80@2500", "api.test@8080"})
	if got["2500"] != "example.com:80" || got["8080"] != "api.test" {
		t.Fatalf("unexpected rules: %#v", got)
	}
}

func TestTunnelConfigurationValidation(t *testing.T) {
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

func TestBridgeStopReleasesListener(t *testing.T) {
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

func TestKeySetCommaSeparated(t *testing.T) {
	got := keySet([]string{"a,b", " c "})
	for _, key := range []string{"a", "b", "c"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("missing key %q in %#v", key, got)
		}
	}
}

func TestServerParseRoutesUsesRouteKeysAndProtocols(t *testing.T) {
	s := &Server{cfg: ServerConfig{
		Key: "default-key",
		Rules: []string{
			"tcp://:10080@[client-a]:80",
			"ptcp://127.0.0.1:10081@[client-b]127.0.0.1:81",
			"udp://:10053@[client-c]:53",
		},
	}}
	routes, err := s.parseRoutes()
	if err != nil {
		t.Fatalf("parseRoutes: %v", err)
	}
	if len(routes) != 3 {
		t.Fatalf("routes len = %d, routes = %#v", len(routes), routes)
	}
	if routes[0].ClientKey != "client-a" || routes[0].TargetAddr != "127.0.0.1:80" {
		t.Fatalf("unexpected first route: %#v", routes[0])
	}
	if routes[1].ClientKey != "client-b" || !routes[1].P2P {
		t.Fatalf("unexpected second route: %#v", routes[1])
	}
	if routes[2].ClientKey != "client-c" || !routes[2].UDP {
		t.Fatalf("unexpected third route: %#v", routes[2])
	}
}

func TestTCPRouteThroughMultiplexBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startTCPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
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

	exposedAddr := freeTCPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: bridgeAddr,
		ParentType: "tcp",
		Key:        "test-key",
		Rules:      []string{"tcp://" + exposedAddr + "@" + targetAddr},
		Timeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer server.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", exposedAddr, 200*time.Millisecond)
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			conn.Close()
			t.Fatalf("write exposed TCP: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		conn.Close()
		if err == nil && string(buf[:n]) == "echo:ping" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for TCP response through tunnel")
}

func TestUDPRouteThroughMultiplexBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startUDPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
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
		Rules:      []string{"udp://" + exposedAddr + "@" + targetAddr},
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
	t.Fatal("timed out waiting for UDP response through tunnel")
}

func TestP2PTCPRouteThroughMultiplexBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startTCPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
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
	t.Fatal("timed out waiting for TCP response through P2P tunnel")
}

func TestP2PUDPRouteThroughMultiplexBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startUDPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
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
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for UDP response through P2P tunnel")
}

func TestUDPRouteThroughMultiplexBridgeCompressed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startUDPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
	bridge, err := NewBridge(BridgeConfig{
		ListenAddr: bridgeAddr,
		LocalType:  "tcp",
		Timeout:    2 * time.Second,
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
		Timeout:    2 * time.Second,
		Compress:   true,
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
		Rules:      []string{"udp://" + exposedAddr + "@" + targetAddr},
		Timeout:    2 * time.Second,
		Compress:   true,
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
		t.Fatalf("dial exposed compressed UDP: %v", err)
	}
	defer conn.Close()

	firstPayload := "hello-compressed-" + strings.Repeat("a", 512)
	buf := make([]byte, 2048)
	deadline := time.Now().Add(4 * time.Second)
	gotFirst := false
	for time.Now().Before(deadline) {
		_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := conn.Write([]byte(firstPayload)); err != nil {
			t.Fatalf("write exposed compressed UDP: %v", err)
		}
		n, err := conn.Read(buf)
		if err == nil && string(buf[:n]) == "echo:"+firstPayload {
			gotFirst = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !gotFirst {
		t.Fatal("timed out waiting for first compressed UDP response through mux tunnel")
	}

	// Verify subsequent datagrams on the same compressed flow reuse the Snappy stream cleanly.
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("second-packet")); err != nil {
		t.Fatalf("write second compressed UDP packet: %v", err)
	}
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "echo:second-packet" {
		t.Fatalf("second compressed UDP reply = (%q, %v), want echo:second-packet", buf[:n], err)
	}
}

func TestP2PUDPRouteThroughMultiplexBridgeCompressed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startUDPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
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
		Compress:   true,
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
		Compress:   true,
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
		t.Fatalf("dial exposed compressed P2P UDP: %v", err)
	}
	defer conn.Close()

	firstPayload := "p2p-compressed-" + strings.Repeat("z", 512)
	buf := make([]byte, 2048)
	deadline := time.Now().Add(5 * time.Second)
	gotFirst := false
	for time.Now().Before(deadline) {
		_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := conn.Write([]byte(firstPayload)); err != nil {
			t.Fatalf("write exposed compressed P2P UDP: %v", err)
		}
		n, err := conn.Read(buf)
		if err == nil && string(buf[:n]) == "echo:"+firstPayload {
			gotFirst = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !gotFirst {
		t.Fatal("timed out waiting for first compressed UDP response through P2P tunnel")
	}

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("p2p-second")); err != nil {
		t.Fatalf("write second compressed P2P UDP packet: %v", err)
	}
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "echo:p2p-second" {
		t.Fatalf("second compressed P2P UDP reply = (%q, %v), want echo:p2p-second", buf[:n], err)
	}
}

func TestP2PFallsBackWhenClientDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := startTCPEcho(t, ctx)
	bridgeAddr := freeTCPUDPAddr(t)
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
	t.Fatal("timed out waiting for TCP response through P2P fallback")
}

func startTCPEcho(t *testing.T, ctx context.Context) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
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

func freeTCPUDPAddr(t *testing.T) string {
	t.Helper()
	for range 8 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("free TCP/UDP addr: %v", err)
		}
		addr := tcp.Addr().String()
		udp, err := net.ListenPacket("udp", addr)
		_ = tcp.Close()
		if err == nil {
			_ = udp.Close()
			return addr
		}
	}
	t.Fatalf("free TCP/UDP addr: unable to reserve a shared port")
	return ""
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

func TestServerPlainTCPRegistrationSeparatesInitialSmuxSYN(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	bridgeErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			bridgeErr <- err
			return
		}
		defer conn.Close()
		// Delay briefly before reading so back-to-back client writes would
		// coalesce in the loopback buffer, then read registration through a
		// discarded bufio.Reader matching official v15.2 bridge -t tcp.
		time.Sleep(15 * time.Millisecond)
		br := bufio.NewReader(conn)
		reg, err := readRegistration(br)
		if err != nil {
			bridgeErr <- err
			return
		}
		if reg.role != serverRole || reg.key != "test-key" {
			bridgeErr <- errors.New("unexpected registration")
			return
		}
		if br.Buffered() != 0 {
			bridgeErr <- errors.New("registration reader swallowed trailing smux bytes")
			return
		}
		sess, err := smux.Server(conn, smux.DefaultConfig())
		if err != nil {
			bridgeErr <- err
			return
		}
		defer sess.Close()
		stream, err := sess.AcceptStream()
		if err != nil {
			bridgeErr <- err
			return
		}
		defer stream.Close()
		h, err := readStreamHeader(stream)
		if err != nil {
			bridgeErr <- err
			return
		}
		if h.protocol != "tcp" || h.target != "127.0.0.1:9999" {
			bridgeErr <- errors.New("unexpected stream header")
			return
		}
		_, err = stream.Write([]byte("ok"))
		bridgeErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	exposedAddr := freeTCPAddr(t)
	server, err := NewServer(ServerConfig{
		BridgeAddr: ln.Addr().String(),
		ParentType: "tcp",
		Key:        "test-key",
		Rules:      []string{"tcp://" + exposedAddr + "@127.0.0.1:9999"},
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()

	probe, err := net.DialTimeout("tcp", exposedAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	_ = probe.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(probe, buf); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("got %q, want %q", buf, "ok")
	}
	if err := <-bridgeErr; err != nil {
		t.Fatalf("bridge error: %v", err)
	}
}
