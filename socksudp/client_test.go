package socksudp

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/utils"
)

func TestDialAssociationRoundTrip(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()

	serverErr := make(chan error, 2)
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			serverErr <- err
			return
		}
		request := make([]byte, 10)
		if _, err := io.ReadFull(conn, request); err != nil {
			serverErr <- err
			return
		}
		port := udp.LocalAddr().(*net.UDPAddr).Port
		reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(port))
		if _, err := conn.Write(reply); err != nil {
			serverErr <- err
			return
		}
		// Match goproxy v15.2, which writes a keepalive NUL byte on the open
		// UDP ASSOCIATE control channel; the client must keep the association
		// alive until the control connection actually closes.
		if _, err := conn.Write([]byte{0x00}); err != nil {
			serverErr <- err
			return
		}
		one := make([]byte, 1)
		_, err = conn.Read(one)
		if err != nil && err != io.EOF {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()
	go func() {
		packet := make([]byte, 65535)
		n, addr, err := udp.ReadFrom(packet)
		if err != nil {
			serverErr <- err
			return
		}
		target, payload, err := SplitDatagram(packet[:n])
		if err != nil {
			serverErr <- err
			return
		}
		if target != "example.com:53" || string(payload) != "query" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		header, _ := BuildHeader(target)
		_, err = udp.WriteTo(append(header, []byte("answer")...), addr)
		serverErr <- err
	}()

	association, err := DialAssociation(t.Context(), tcp.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := association.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := association.WriteTo([]byte("query"), "example.com:53"); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 64)
	n, target, err := association.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:53" || string(response[:n]) != "answer" {
		t.Fatalf("response target=%q payload=%q", target, response[:n])
	}
	if err := association.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
}

func TestOutboundAssociateAdvertisesActualUDPPort(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()

	expectedPort := make(chan int, 1)
	serverErr := make(chan error, 2)
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			serverErr <- err
			return
		}
		request := make([]byte, 10)
		if _, err := io.ReadFull(conn, request); err != nil {
			serverErr <- err
			return
		}
		if request[3] != 0x01 {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		declaredPort := int(binary.BigEndian.Uint16(request[8:10]))
		if declaredPort == 0 {
			serverErr <- io.ErrShortWrite
			return
		}
		expectedPort <- declaredPort
		port := udp.LocalAddr().(*net.UDPAddr).Port
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(port))
		if _, err := conn.Write(reply); err != nil {
			serverErr <- err
			return
		}
		// Match goproxy v15.2, which writes a keepalive NUL byte on the open
		// UDP ASSOCIATE control channel; the client must keep the association
		// alive until the control connection actually closes.
		if _, err := conn.Write([]byte{0x00}); err != nil {
			serverErr <- err
			return
		}
		one := make([]byte, 1)
		_, err = conn.Read(one)
		if err != nil && err != io.EOF {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()
	go func() {
		packet := make([]byte, 65535)
		n, addr, err := udp.ReadFrom(packet)
		if err != nil {
			serverErr <- err
			return
		}
		wantPort := <-expectedPort
		if addr.(*net.UDPAddr).Port != wantPort {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		target, payload, err := SplitDatagram(packet[:n])
		if err != nil || target != "example.com:53" || string(payload) != "strict" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		header, _ := BuildHeader(target)
		_, err = udp.WriteTo(append(header, []byte("ok")...), addr)
		serverErr <- err
	}()

	control, err := net.DialTimeout("tcp4", tcp.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	association, err := (Outbound{}).Associate(t.Context(), control, tcp.Addr().String(), "", "", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := association.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := association.WriteTo([]byte("strict"), "example.com:53"); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 64)
	n, target, err := association.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:53" || string(response[:n]) != "ok" {
		t.Fatalf("response target=%q payload=%q", target, response[:n])
	}
	if err := association.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
}

func TestDialAssociationRejectsMalformedReplies(t *testing.T) {
	tests := []struct {
		name  string
		reply []byte
	}{
		{name: "version", reply: []byte{0x04, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53}},
		{name: "reserved", reply: []byte{0x05, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53}},
		{name: "zero relay port", reply: []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				greeting := make([]byte, 3)
				if _, err := io.ReadFull(conn, greeting); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				request := make([]byte, 10)
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				_, _ = conn.Write(test.reply)
			}()
			if association, err := DialAssociation(t.Context(), listener.Addr().String(), time.Second); err == nil {
				_ = association.Close()
				t.Fatal("accepted malformed UDP ASSOCIATE reply")
			}
			<-serverDone
		})
	}
}

func TestValidateAndFormatUDPKeyRule(t *testing.T) {
	for _, valid := range []string{"", "src", "src-local", "SRC", " src-local "} {
		if err := ValidateUDPKeyRule(valid); err != nil {
			t.Fatalf("ValidateUDPKeyRule(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{"bogus", "dst", "local"} {
		if err := ValidateUDPKeyRule(invalid); err == nil {
			t.Fatalf("ValidateUDPKeyRule(%q) = nil, want error", invalid)
		}
	}
	if got := FormatUDPFlowKey("src", "10.0.0.1:1234", "127.0.0.1:1080"); got != "10.0.0.1:1234" {
		t.Fatalf("FormatUDPFlowKey(src) = %q", got)
	}
	if got := FormatUDPFlowKey("", "10.0.0.1:1234", "127.0.0.1:1080"); got != "10.0.0.1:1234" {
		t.Fatalf("FormatUDPFlowKey(empty) = %q", got)
	}
	if got := FormatUDPFlowKey("src-local", "10.0.0.1:1234", "127.0.0.1:1080"); got != "10.0.0.1:1234|127.0.0.1:1080" {
		t.Fatalf("FormatUDPFlowKey(src-local) = %q", got)
	}

	ep1 := utils.UpstreamEndpoint{Proto: "socks", Addr: "127.0.0.1:1080", Transport: "tcp"}
	ep2 := utils.UpstreamEndpoint{Proto: "socks", Addr: "127.0.0.1:1080", Transport: "tls", TLS: true}
	kPassA := FormatAssociationCacheKey(ep1, "tcp", "user1", "pass-A", "127.0.0.1", "src", "10.0.0.1:1234", "127.0.0.1:1080")
	kPassB := FormatAssociationCacheKey(ep1, "tcp", "user1", "pass-B", "127.0.0.1", "src", "10.0.0.1:1234", "127.0.0.1:1080")
	kTLS := FormatAssociationCacheKey(ep2, "tcp", "user1", "pass-A", "127.0.0.1", "src", "10.0.0.1:1234", "127.0.0.1:1080")
	if kPassA == kPassB {
		t.Fatal("cache key collided across different upstream passwords")
	}
	if kPassA == kTLS {
		t.Fatal("cache key collided across different upstream transports")
	}
	if strings.Contains(kPassA, "pass-A") {
		t.Fatal("cache key exposed raw upstream password")
	}
}

func startMockSocksUDPServer(t *testing.T, user, pass string) (string, *atomic.Int32, func()) {
	t.Helper()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udp.Close()
		t.Fatal(err)
	}
	var assocCount atomic.Int32
	var mu sync.Mutex
	var controls []net.Conn
	closeControls := func() {
		mu.Lock()
		list := controls
		controls = nil
		mu.Unlock()
		for _, c := range list {
			_ = c.Close()
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		packet := make([]byte, 65535)
		for {
			n, addr, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			target, payload, err := SplitDatagram(packet[:n])
			if err != nil {
				continue
			}
			header, err := BuildHeader(target)
			if err != nil {
				continue
			}
			reply := append(header, []byte("echo:")...)
			reply = append(reply, payload...)
			_, _ = udp.WriteTo(reply, addr)
		}
	}()
	go func() {
		defer wg.Done()
		udpPort := uint16(udp.LocalAddr().(*net.UDPAddr).Port)
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			assocCount.Add(1)
			mu.Lock()
			controls = append(controls, conn)
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				var greet [2]byte
				if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				methods := make([]byte, int(greet[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if user != "" || pass != "" {
					if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
						return
					}
					var authHdr [2]byte
					if _, err := io.ReadFull(c, authHdr[:]); err != nil || authHdr[0] != 0x01 {
						return
					}
					u := make([]byte, int(authHdr[1]))
					if _, err := io.ReadFull(c, u); err != nil {
						return
					}
					var pLen [1]byte
					if _, err := io.ReadFull(c, pLen[:]); err != nil {
						return
					}
					p := make([]byte, int(pLen[0]))
					if _, err := io.ReadFull(c, p); err != nil {
						return
					}
					if string(u) != user || string(p) != pass {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
						return
					}
				} else {
					if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
						return
					}
				}
				var req [10]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x03 || req[3] != 0x01 {
					return
				}
				reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], udpPort)
				if _, err := c.Write(reply); err != nil {
					return
				}
				var one [1]byte
				for {
					if _, err := c.Read(one[:]); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = tcp.Close()
		_ = udp.Close()
		closeControls()
		wg.Wait()
	})
	return tcp.Addr().String(), &assocCount, closeControls
}

func TestAssociationCacheReuseConcurrentAndEviction(t *testing.T) {
	t.Run("reuse-and-auth", func(t *testing.T) {
		addr, assocCount, _ := startMockSocksUDPServer(t, "u1", "p1")
		cache := NewAssociationCache(time.Minute)
		defer cache.Close()
		const key = "flow-1"
		for i := range 3 {
			assoc := cache.Acquire(key)
			if assoc == nil {
				var err error
				assoc, err = DialAssociationAuthWithDialer(t.Context(), addr, "u1", "p1", 2*time.Second, &net.Dialer{Timeout: 2 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				if assoc.RemoteAddr() == nil || !assoc.Alive() {
					t.Fatal("dialed association missing remote addr or not alive")
				}
			}
			msg := fmt.Sprintf("msg-%d", i)
			from, reply, reusable, err := assoc.ExchangeCached(t.Context(), "example.com:53", []byte(msg), 2*time.Second, "socks5://"+addr, nil)
			if err != nil || !reusable || from != "example.com:53" || string(reply) != "echo:"+msg {
				_ = assoc.Close()
				t.Fatalf("exchange %d: from=%q reply=%q reusable=%v err=%v", i, from, reply, reusable, err)
			}
			cache.Release(key, assoc)
		}
		if got := assocCount.Load(); got != 1 {
			t.Fatalf("TCP UDP ASSOCIATE count = %d, want 1", got)
		}
	})

	t.Run("concurrent-race", func(t *testing.T) {
		addr, _, _ := startMockSocksUDPServer(t, "", "")
		cache := NewAssociationCache(time.Minute)
		defer cache.Close()
		const key = "shared-flow"
		var wg sync.WaitGroup
		errCh := make(chan error, 8*5)
		for g := range 8 {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for i := range 5 {
					assoc := cache.Acquire(key)
					if assoc == nil {
						var err error
						assoc, err = DialAssociationAuthWithDialer(context.Background(), addr, "", "", 2*time.Second, &net.Dialer{Timeout: 2 * time.Second})
						if err != nil {
							errCh <- err
							return
						}
					}
					msg := fmt.Sprintf("w%d-m%d", worker, i)
					_, reply, reusable, err := assoc.ExchangeCached(context.Background(), "example.com:53", []byte(msg), 2*time.Second, "socks5://"+addr, nil)
					if err != nil {
						_ = assoc.Close()
						errCh <- err
						return
					}
					if string(reply) != "echo:"+msg {
						_ = assoc.Close()
						errCh <- fmt.Errorf("reply=%q, want %q", reply, "echo:"+msg)
						return
					}
					if reusable {
						cache.Release(key, assoc)
					} else {
						_ = assoc.Close()
					}
				}
			}(g)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})

	t.Run("dead-control-eviction", func(t *testing.T) {
		addr, _, closeControls := startMockSocksUDPServer(t, "", "")
		cache := NewAssociationCache(time.Minute)
		defer cache.Close()
		assoc, err := DialAssociationAuthWithDialer(t.Context(), addr, "", "", 2*time.Second, &net.Dialer{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_, reply, reusable, err := assoc.ExchangeCached(t.Context(), "example.com:53", []byte("ping"), 2*time.Second, "socks5://"+addr, nil)
		if err != nil || !reusable || string(reply) != "echo:ping" {
			_ = assoc.Close()
			t.Fatalf("initial exchange: reply=%q reusable=%v err=%v", reply, reusable, err)
		}
		cache.Release("evict-key", assoc)
		closeControls()
		deadline := time.Now().Add(2 * time.Second)
		for assoc.Alive() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if assoc.Alive() {
			t.Fatal("association stayed alive after control connection closed")
		}
		if got := cache.Acquire("evict-key"); got != nil {
			_ = got.Close()
			t.Fatal("Acquire returned a dead association")
		}
	})

	t.Run("ttl-expiry", func(t *testing.T) {
		addr, _, _ := startMockSocksUDPServer(t, "", "")
		cache := NewAssociationCache(30 * time.Millisecond)
		defer cache.Close()
		assoc, err := DialAssociationAuthWithDialer(t.Context(), addr, "", "", 2*time.Second, &net.Dialer{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		cache.Release("ttl-key", assoc)
		time.Sleep(60 * time.Millisecond)
		if got := cache.Acquire("ttl-key"); got != nil {
			_ = got.Close()
			t.Fatal("Acquire returned an expired association")
		}
		if assoc.Alive() {
			t.Fatal("expired association was not closed on eviction")
		}
	})
}
