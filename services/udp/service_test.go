package udp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestTargetAddrMirrorsLocalPortUnlessLocked(t *testing.T) {
	svc := &Service{cfg: Config{LocalAddrs: []string{":33080", ":33081"}}}
	got := svc.targetAddr("192.0.2.1:0", "127.0.0.1:33081")
	if got != "192.0.2.1:33081" {
		t.Fatalf("targetAddr = %q", got)
	}

	svc.cfg.LockPort = true
	got = svc.targetAddr("192.0.2.1:2222", "127.0.0.1:33081")
	if got != "192.0.2.1:2222" {
		t.Fatalf("targetAddr locked = %q", got)
	}
}

func TestContextCancellationClosesUDPListeners(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentAddrs: []string{"127.0.0.1:9"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)

	listener := svc.listeners[0]
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, _, err := listener.ReadPacket(buf)
		readErr <- err
	}()
	cancel()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("UDP listener returned a packet after context cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UDP listener remained open after context cancellation")
	}
}

func TestOutboundSourceAtFramedUDPParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses multiple addresses in the Linux loopback /8")
	}
	parent, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	_ = parent.SetDeadline(time.Now().Add(5 * time.Second))
	svc, err := New(Config{ParentType: "tcp", ParentAddrs: []string{parent.Addr().String()},
		BindListen: true, BindIPs: []string{"127.0.0.2:5353"}})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	for _, tc := range []struct{ listener, want string }{
		{"127.0.0.3:5353", "127.0.0.2"},
		{"127.0.0.3:5354", "127.0.0.3"},
	} {
		conn, err := svc.dial(t.Context(), parent.Addr().String(), tc.listener, "127.0.0.1:12345")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		peer, err := parent.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		got := peer.RemoteAddr().(*net.TCPAddr).IP.String()
		_ = peer.Close()
		if got != tc.want {
			t.Fatalf("origin observed %s for %s, want %s", got, tc.listener, tc.want)
		}
	}
}

func TestWildcardUDPTracksDestinationAndDeliveredTraffic(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses two addresses in the Linux loopback /8")
	}
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	target, client := listen(), listen()
	reports := make(chan url.Values, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reports <- r.URL.Query()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()
	svc, err := New(Config{LocalAddrs: []string{":0"}, ParentAddrs: []string{target.LocalAddr().String()},
		BindListen: true, TrafficURL: api.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	port := svc.listeners[0].LocalAddr().(*net.UDPAddr).Port
	wantBytes := map[string]string{}
	wantPeer := map[string]string{}
	buf := make([]byte, 64)
	for i, query := range []string{"first", "second request"} {
		entry := &net.UDPAddr{IP: net.IPv4(127, 0, 0, byte(i+1)), Port: port}
		if _, err := client.WriteToUDP([]byte(query), entry); err != nil {
			t.Fatal(err)
		}
		n, peer, err := target.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != query || !peer.IP.Equal(entry.IP) {
			t.Fatalf("target received %q from %v through %v, error %v", buf[:n], peer, entry, err)
		}
		reply := "reply to " + query
		if _, err := target.WriteToUDP([]byte(reply), peer); err != nil {
			t.Fatal(err)
		}
		n, from, err := client.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != reply || from.String() != entry.String() {
			t.Fatalf("client received %q from %v, want %v, error %v", buf[:n], from, entry, err)
		}
		wantBytes[entry.String()] = strconv.Itoa(len(query) + len(reply))
		wantPeer[entry.String()] = peer.String()
	}
	svc.Stop()
	for range 2 {
		select {
		case report := <-reports:
			entry := report.Get("server_addr")
			if wantBytes[entry] == "" || report.Get("bytes") != wantBytes[entry] || report.Get("out_local_addr") != wantPeer[entry] ||
				report.Get("client_addr") != client.LocalAddr().String() || report.Get("out_remote_addr") != target.LocalAddr().String() {
				t.Fatalf("unexpected flow report %v", report)
			}
			delete(wantBytes, entry)
		case <-time.After(time.Second):
			t.Fatalf("missing completed UDP reports for %v", wantBytes)
		}
	}
}

func TestUDPMultipleParentsRoundRobinAndGCInterval(t *testing.T) {
	if _, err := New(Config{ParentAddrs: []string{"127.0.0.1:9"}, GCInterval: -time.Second}); err == nil {
		t.Fatal("expected negative GCInterval to fail")
	}

	echo := func(tag string) *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		go func() {
			buf := make([]byte, 256)
			for {
				n, peer, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, _ = c.WriteToUDP([]byte(tag+":"+string(buf[:n])), peer)
			}
		}()
		return c
	}
	p1 := echo("p1")
	p2 := echo("p2")

	svc, err := New(Config{
		LocalAddrs:  []string{"127.0.0.1:0"},
		ParentAddrs: []string{p1.LocalAddr().String(), p2.LocalAddr().String()},
		GCInterval:  5 * time.Second,
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	// Allow the background multi-parent health probe goroutine to execute.
	time.Sleep(150 * time.Millisecond)
	entry := svc.listeners[0].LocalAddr().(*net.UDPAddr)

	seen := map[string]bool{}
	for _, msg := range []string{"one", "two"} {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.WriteToUDP([]byte(msg), entry); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, _, err := c.ReadFromUDP(buf)
		_ = c.Close()
		if err != nil {
			t.Fatal(err)
		}
		seen[string(buf[:n])] = true
	}
	if !seen["p1:one"] || !seen["p2:two"] {
		t.Fatalf("expected round-robin across both parents, got replies %v", seen)
	}
}
