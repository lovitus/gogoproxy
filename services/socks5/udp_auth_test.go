package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/auth"
	"goproxy/services/socks5/wire"
)

func TestSocksUDPAssociateCallsAuthAPIAgain(t *testing.T) {
	for _, tc := range []struct {
		name, user, pass string
		wantReply        byte
	}{
		{"anonymous", "", "", repSuccess},
		{"optional login", "guest", "test-pass", repSuccess},
		{"UDP decision denied", "guest", "test-pass", repNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				q := r.URL.Query()
				if q.Get("user") != tc.user || q.Get("pass") != tc.pass || q.Get("service") != "socks" ||
					q.Get("sps") != "0" || q.Get("target") != "" {
					t.Error("SOCKS authentication callback did not preserve the negotiated identity or service")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if call == 2 && tc.wantReply == repNotAllowed {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)
			_, addr := startSocksUDPService(t, Config{AuthURL: api.URL, AuthCache: time.Hour, AuthNoUser: true, UDPEnabled: true})
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if err := wire.Negotiate(conn, tc.user, tc.pass); err != nil {
				t.Fatal(err)
			}
			reply := socksUDPAssociate(t, conn)
			if reply[1] != tc.wantReply {
				t.Fatalf("UDP ASSOCIATE reply = %d, want %d", reply[1], tc.wantReply)
			}
			if tc.wantReply == repNotAllowed && binary.BigEndian.Uint16(reply[8:]) != 0 {
				t.Fatal("refused association advertised a relay port")
			}
			if got := calls.Load(); got != 2 {
				t.Fatalf("auth calls = %d, want 2", got)
			}
		})
	}
}

func TestSocksExplicitRandomFixedUDPPortIsShared(t *testing.T) {
	svc, addr := startSocksUDPService(t, Config{UDPEnabled: true, UDPFixed: true})
	if svc.fixedUDP == nil {
		t.Fatal("fixed UDP relay was not created")
	}
	wantPort := svc.fixedUDP.Addr().(*net.UDPAddr).Port
	if wantPort == 0 {
		t.Fatal("fixed UDP relay did not receive a random port")
	}
	for range 2 {
		conn := dialSocksNoAuth(t, addr)
		reply := socksUDPAssociate(t, conn)
		_ = conn.Close()
		if got := int(binary.BigEndian.Uint16(reply[8:10])); got != wantPort {
			t.Fatalf("UDP relay port = %d, want shared port %d", got, wantPort)
		}
	}
}

func TestUDPAssociateEndpointIsNotTreatedAsRemoteTarget(t *testing.T) {
	_, addr := startSocksUDPService(t, Config{
		UDPEnabled:   true,
		StopPortFile: "str://54321",
	})
	conn := dialSocksNoAuth(t, addr)
	defer conn.Close()
	request := []byte{socks5Ver, cmdUDPAssoc, 0x00, atypIPv4, 127, 0, 0, 1, 0xd4, 0x31}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != repSuccess {
		t.Fatalf("UDP ASSOCIATE reply = %x", reply)
	}
}

func TestSocksUDPAssociateViaAuthenticatedParent(t *testing.T) {
	parent, parentAddr := startSocksUDPService(t, Config{
		AuthPairs:  []string{"parent-user:parent-pass"},
		UDPEnabled: true,
	})
	_ = parent
	_, childAddr := startSocksUDPService(t, Config{
		ParentAddrs: []string{parentAddr},
		ParentAuth:  "parent-user:parent-pass",
		Always:      true,
		UDPEnabled:  true,
	})

	control := dialSocksNoAuth(t, childAddr)
	defer control.Close()
	reply := socksUDPAssociate(t, control)
	relayAddr := udpRelayAddr(t, childAddr, reply)
	target := startSocksUDPEcho(t, false)

	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	packet, err := buildUDPHeaderTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	packet = append(packet, []byte("through-parent")...)
	if _, err := client.WriteTo(packet, relayAddr); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	gotTarget, payload, err := splitUDPDatagram(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if gotTarget != target || string(payload) != "through-parent" {
		t.Fatalf("target=%q payload=%q", gotTarget, payload)
	}
}

func TestSocksUDPIntelligentRetryChargesActualWrites(t *testing.T) {
	const (
		directTimeout    = "direct sent but received no reply"
		directBindFailed = "direct source could not bind"
		parentRefused    = "parent refused association"
		frameTooLarge    = "parent framing rejected the second write"
		idleBeforeWrite  = "parent control EOF while waiting for upload"
		closedAfterWrite = "parent control EOF after the second write"
	)
	reply := []byte("parent reply")
	for _, scenario := range []string{directTimeout, directBindFailed, parentRefused, frameTooLarge, idleBeforeWrite, closedAfterWrite} {
		t.Run(scenario, func(t *testing.T) {
			if scenario == frameTooLarge && runtime.GOOS == "darwin" {
				// Darwin rejects the client-side UDP datagram before it reaches the
				// proxy at sizes that are valid under the RFC 1928 relay limit. The
				// same framing path is exercised by the Linux hosted test.
				t.Skip("Darwin UDP socket limit prevents sending the framing-boundary datagram")
			}
			rate, size := 1024, 2048
			network, bind := "udp4", "127.0.0.1:0"
			switch scenario {
			case frameTooLarge:
				network, bind = "udp6", "[::1]:0"
				rate, size = 65486, 65486 // With the IPv6 header the frame exceeds the relay limit by one byte.
			case idleBeforeWrite:
				size = 4 * rate // Even a full bucket needs three more seconds to release this retry.
			}
			query := bytes.Repeat([]byte{'q'}, size)
			ready, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			var parentCalls atomic.Int32
			parentAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if parentCalls.Add(1) == 1 {
					close(ready)
					select {
					case <-resume:
					case <-r.Context().Done():
						return
					case <-time.After(5 * time.Second):
						w.WriteHeader(http.StatusRequestTimeout)
						return
					}
				}
				if scenario == parentRefused {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(parentAuth.Close)
			parentConfig := Config{UDPEnabled: true, UDPFixed: true, AuthURL: parentAuth.URL, AuthNoUser: true}
			if scenario == idleBeforeWrite {
				parentConfig.UDPIdle = 350 * time.Millisecond
			}
			parentService, parent := startSocksUDPService(t, parentConfig)
			parentRelay := net.JoinHostPort("127.0.0.1", strconv.Itoa(parentService.fixedUDP.Addr().(*net.UDPAddr).Port))

			origin, err := net.ListenPacket(network, bind)
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			target := origin.LocalAddr().String()
			type report struct{ via, bytes, local, remote string }
			reports := make(chan report, 4)
			var badSource atomic.Bool
			badSource.Store(scenario == directBindFailed)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.URL.Path == "/auth" {
					w.Header().Set("ipTotalRate", strconv.Itoa(rate))
					if badSource.Load() {
						w.Header().Set("outgoing", "invalid-source")
					}
				} else if q.Get("target_addr") == target {
					reports <- report{q.Get("upstream"), q.Get("bytes"), q.Get("out_local_addr"), q.Get("out_remote_addr")}
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)
			_, child := startSocksUDPService(t, Config{UDPEnabled: true, Intelligent: "intelligent", ParentAddrs: []string{parent},
				AuthURL: api.URL + "/auth", AuthNoUser: true, TrafficURL: api.URL + "/traffic", Timeout: 3 * time.Second})
			open := func() *net.UDPConn {
				t.Helper()
				control := dialSocksNoAuth(t, child)
				t.Cleanup(func() { _ = control.Close() })
				relay := udpRelayAddr(t, child, socksUDPAssociate(t, control))
				conn, err := net.DialUDP("udp4", nil, relay)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			request := open()
			badSource.Store(false)
			probe := open()
			if err := origin.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
				t.Fatal(err)
			}
			send := func(conn *net.UDPConn, dst string, p []byte) {
				t.Helper()
				h, err := buildUDPHeaderTarget(dst)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(append(h, p...)); err != nil {
					t.Fatal(err)
				}
			}
			readReply := func(conn *net.UDPConn, dst string, want []byte) {
				t.Helper()
				var b [65535]byte
				n, err := conn.Read(b[:])
				if err != nil {
					t.Fatal(err)
				}
				from, p, err := splitUDPDatagram(b[:n])
				if err != nil || from != dst || !bytes.Equal(p, want) {
					t.Fatalf("unexpected reply from %q, payload length %d, error %v", from, len(p), err)
				}
			}
			readOrigin := func() net.Addr {
				t.Helper()
				var b [65535]byte
				n, peer, err := origin.ReadFrom(b[:])
				if err != nil || !bytes.Equal(b[:n], query) {
					t.Fatalf("origin received %d bytes from %v, error %v", n, peer, err)
				}
				return peer
			}
			if scenario == frameTooLarge {
				// ATYP=domain "::1" fits on ingress. The canonical IPv6 parent frame is 12 bytes larger.
				port := uint16(origin.LocalAddr().(*net.UDPAddr).Port)
				h := binary.BigEndian.AppendUint16([]byte{0, 0, 0, atypDomain, 3, ':', ':', '1'}, port)
				if _, err := request.Write(append(h, query...)); err != nil {
					t.Fatal(err)
				}
			} else {
				send(request, target, query)
			}
			var directPeer net.Addr
			if scenario != directBindFailed {
				directPeer = readOrigin() // Leave the direct datagram unanswered.
			}
			select {
			case <-ready:
			case <-time.After(7 * time.Second):
				t.Fatal("request did not reach the parent's SOCKS handshake")
			}
			echo := startSocksUDPEcho(t, false)
			half := bytes.Repeat([]byte{'p'}, rate/2)
			spendBurst := func() {
				t.Helper()
				send(probe, echo, half)
				readReply(probe, echo, half)
			}
			want := make(map[string]int)
			var releasedAt time.Time
			var parentStopped chan struct{}
			switch scenario {
			case frameTooLarge, parentRefused, idleBeforeWrite:
				// The direct read timeout replenished the bucket before the retry.
				releasedAt = time.Now()
				release()
				if scenario == frameTooLarge || scenario == idleBeforeWrite {
					want["socks5://"+parent] = 0
				}
			default:
				spendBurst()
				releasedAt = time.Now()
				release()
				parentPeer := readOrigin()
				elapsed := time.Since(releasedAt)
				if directPeer != nil && elapsed < 1500*time.Millisecond {
					t.Errorf("second copy reached the origin after %s with a depleted %d B/s budget", elapsed, rate)
				}
				if directPeer == nil && elapsed >= 1500*time.Millisecond {
					t.Errorf("first successful upload took %s after the parent was released", elapsed)
				}
				want["socks5://"+parent] = len(query)
				if scenario == closedAfterWrite {
					// The origin saw the second datagram. End the parent's control connection without a reply.
					parentStopped = make(chan struct{})
					go func() {
						defer close(parentStopped)
						parentService.Stop()
					}()
				} else {
					if _, err := origin.WriteTo(reply, parentPeer); err != nil {
						t.Fatal(err)
					}
					readReply(request, target, reply)
					want["socks5://"+parent] += len(reply)
				}
			}
			if directPeer != nil {
				want[""] = len(query)
			}
			for len(want) > 0 {
				select {
				case got := <-reports:
					count, ok := want[got.via]
					if !ok || got.bytes != strconv.Itoa(count) || got.local == "" || got.remote == "" {
						t.Fatalf("unexpected egress accounting %+v, outstanding %v", got, want)
					}
					if got.via == "" && (got.local != directPeer.String() || got.remote != target) {
						t.Fatalf("direct report used different sockets: %+v", got)
					}
					if got.via != "" && got.remote != parentRelay {
						t.Fatalf("parent report used remote %q, want relay %q", got.remote, parentRelay)
					}
					delete(want, got.via)
				case <-time.After(4 * time.Second):
					t.Fatalf("missing traffic reports %v", want)
				}
			}
			switch scenario {
			case frameTooLarge, parentRefused:
				start := time.Now()
				spendBurst()
				if elapsed := time.Since(start); elapsed >= 700*time.Millisecond {
					t.Errorf("unused parent upload allowance was unavailable to the next exchange for %s", elapsed)
				}
			case idleBeforeWrite:
				spendBurst()
				if elapsed := time.Since(releasedAt); elapsed >= 1500*time.Millisecond {
					t.Errorf("a closed parent held the shared upload budget for %s", elapsed)
				}
				if err := origin.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if _, from, err := origin.ReadFrom(b[:]); err == nil {
					t.Fatalf("origin received a second datagram from %s before the parent expired", from)
				} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
					t.Fatal(err)
				}
			case closedAfterWrite:
				spendBurst()
				// Two upload bursts reached the parent, followed by one independent echo burst.
				if elapsed := time.Since(releasedAt); elapsed < 2600*time.Millisecond {
					t.Errorf("a completed parent upload was refunded after control EOF: three bursts took %s", elapsed)
				}
				select {
				case <-parentStopped:
				case <-time.After(3 * time.Second):
					t.Fatal("parent did not stop")
				}
			}
		})
	}
}

func TestSocksUDPDirectHonorsBindIP(t *testing.T) {
	seenSource := startSocksUDPEcho(t, true)
	svc := &Service{cfg: Config{
		BindIPs: []string{"127.0.0.1:33080"},
		Timeout: time.Second,
	}}
	_, payload, err := svc.exchangeUDPDirect(context.Background(), seenSource, []byte("source"), "127.0.0.1:33080", authResultOK())
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := net.SplitHostPort(string(payload))
	if err != nil {
		t.Fatalf("echoed source %q: %v", payload, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("UDP source IP = %s, want 127.0.0.1", host)
	}
}

func TestSocksUDPConcurrentDatagramsDoNotSharePayloadBuffers(t *testing.T) {
	_, addr := startSocksUDPService(t, Config{UDPEnabled: true, Timeout: 5 * time.Second})
	control := dialSocksNoAuth(t, addr)
	defer control.Close()
	relay := udpRelayAddr(t, addr, socksUDPAssociate(t, control))
	target := startSocksUDPEcho(t, false)
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	header, err := buildUDPHeaderTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	const count = 16
	want := make(map[string]bool, count)
	for i := 0; i < count; i++ {
		payload := fmt.Sprintf("packet-%02d-%s", i, string(make([]byte, 256+i)))
		want[payload] = true
		packet := append(append([]byte(nil), header...), payload...)
		if _, err := client.WriteTo(packet, relay); err != nil {
			t.Fatal(err)
		}
	}
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 65535)
	for i := 0; i < count; i++ {
		n, _, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		_, payload, err := splitUDPDatagram(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		key := string(payload)
		if !want[key] {
			t.Fatalf("unexpected or corrupted payload of length %d", len(payload))
		}
		delete(want, key)
	}
}

func TestSocksFixedUDPPortSupportsConcurrentAssociations(t *testing.T) {
	udpPort := freeSocksUDPPort(t)
	_, addr := startSocksUDPService(t, Config{UDPPort: udpPort})
	target := startSocksUDPEcho(t, false)

	type client struct {
		control net.Conn
		packet  net.PacketConn
		relay   *net.UDPAddr
	}
	clients := make([]client, 2)
	for i := range clients {
		packet, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer packet.Close()
		control := dialSocksNoAuth(t, addr)
		defer control.Close()
		reply := socksUDPAssociateFrom(t, control, packet.LocalAddr().(*net.UDPAddr))
		if got := int(binary.BigEndian.Uint16(reply[8:10])); got != udpPort {
			t.Fatalf("client %d relay port = %d, want %d", i, got, udpPort)
		}
		clients[i] = client{control: control, packet: packet, relay: udpRelayAddr(t, addr, reply)}
	}
	header, err := buildUDPHeaderTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	for i, client := range clients {
		payload := fmt.Sprintf("fixed-client-%d", i)
		packet := append(append([]byte(nil), header...), payload...)
		if _, err := client.packet.WriteTo(packet, client.relay); err != nil {
			t.Fatal(err)
		}
	}
	for i, client := range clients {
		_ = client.packet.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		n, _, err := client.packet.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		_, payload, err := splitUDPDatagram(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("fixed-client-%d", i); string(payload) != want {
			t.Fatalf("client %d payload = %q, want %q", i, payload, want)
		}
	}
}

func startSocksUDPService(t *testing.T, cfg Config) (*Service, string) {
	t.Helper()
	cfg.LocalAddrs = []string{"127.0.0.1:0"}
	cfg.LocalType = "tcp"
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	return svc, svc.lners[0].Addr().String()
}

func udpRelayAddr(t *testing.T, tcpAddr string, reply []byte) *net.UDPAddr {
	t.Helper()
	if len(reply) != 10 || reply[1] != repSuccess {
		t.Fatalf("invalid UDP associate reply %v", reply)
	}
	host := net.IP(reply[4:8]).String()
	if net.ParseIP(host).IsUnspecified() {
		host, _, _ = net.SplitHostPort(tcpAddr)
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(reply[8:10])))))
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func startSocksUDPEcho(t *testing.T, echoSource bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			payload := append([]byte(nil), buf[:n]...)
			if echoSource {
				payload = []byte(addr.String())
			}
			_, _ = pc.WriteTo(payload, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func freeSocksUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func authResultOK() auth.Result {
	return auth.Result{OK: true}
}

func dialSocksNoAuth(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{socks5Ver, 1, noAuth}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	if resp[0] != socks5Ver || resp[1] != noAuth {
		t.Fatalf("greeting = %v", resp)
	}
	return conn
}

func socksUDPAssociate(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	return socksUDPAssociateFrom(t, conn, nil)
}

func socksUDPAssociateFrom(t *testing.T, conn net.Conn, source *net.UDPAddr) []byte {
	t.Helper()
	req := []byte{socks5Ver, cmdUDPAssoc, 0, atypIPv4, 0, 0, 0, 0, 0, 0}
	if source != nil {
		copy(req[4:8], source.IP.To4())
		binary.BigEndian.PutUint16(req[8:], uint16(source.Port))
	}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(resp[8:10]) == 0 && resp[1] == repSuccess {
		t.Fatal("UDP ASSOCIATE returned success with port 0")
	}
	return resp
}

func TestSocksFixedUDPPortIPv6Loopback(t *testing.T) {
	probeTCP, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback TCP unavailable: %v", err)
	}
	_ = probeTCP.Close()
	probeUDP, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback UDP unavailable: %v", err)
	}
	udpPort := probeUDP.LocalAddr().(*net.UDPAddr).Port
	_ = probeUDP.Close()

	svc, err := New(Config{
		LocalAddrs: []string{"[::1]:0"},
		LocalType:  "tcp",
		UDPPort:    udpPort,
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	if svc.fixedUDP == nil {
		t.Fatal("fixed UDP relay was not created")
	}
	bound := svc.fixedUDP.Addr().(*net.UDPAddr)
	if !bound.IP.Equal(net.IPv6loopback) || bound.Port != udpPort {
		t.Fatalf("fixed UDP addr = %s, want [::1]:%d", bound, udpPort)
	}

	echo, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()
	target := echo.LocalAddr().String()

	control, err := net.DialTimeout("tcp6", svc.lners[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := control.Write([]byte{socks5Ver, 1, noAuth}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(control, greet[:]); err != nil || greet != [2]byte{socks5Ver, noAuth} {
		t.Fatalf("greeting = %x, err = %v", greet, err)
	}
	req := make([]byte, 22)
	req[0], req[1], req[2], req[3] = socks5Ver, cmdUDPAssoc, 0, atypIPv6
	if _, err := control.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 22)
	if _, err := io.ReadFull(control, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != repSuccess || reply[3] != atypIPv6 || !net.IP(reply[4:20]).Equal(net.IPv6loopback) {
		t.Fatalf("IPv6 UDP ASSOCIATE reply = %x", reply)
	}
	if gotPort := int(binary.BigEndian.Uint16(reply[20:22])); gotPort != udpPort {
		t.Fatalf("IPv6 UDP relay port = %d, want %d", gotPort, udpPort)
	}

	client, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	header, err := buildUDPHeaderTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	relay := &net.UDPAddr{IP: net.IPv6loopback, Port: udpPort}
	if _, err := client.WriteTo(append(header, []byte("ipv6-fixed-udp")...), relay); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	gotTarget, payload, err := splitUDPDatagram(buf[:n])
	if err != nil || gotTarget != target || string(payload) != "ipv6-fixed-udp" {
		t.Fatalf("target=%q payload=%q err=%v", gotTarget, payload, err)
	}
}

func TestSocksUDPPortCacheAndKeyRuleValidation(t *testing.T) {
	if svc, err := New(Config{UDPKeyRule: "bogus"}); err == nil {
		svc.Stop()
		t.Fatal("accepted invalid UDPKeyRule")
	}
	_, parentAddr := startSocksUDPService(t, Config{UDPEnabled: true})
	_, childAddr := startSocksUDPService(t, Config{
		ParentAddrs:  []string{parentAddr},
		Always:       true,
		UDPEnabled:   true,
		UDPPortCache: true,
		UDPKeyRule:   "src-local",
	})
	control := dialSocksNoAuth(t, childAddr)
	defer control.Close()
	relay := udpRelayAddr(t, childAddr, socksUDPAssociate(t, control))
	target := startSocksUDPEcho(t, false)
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	header, err := buildUDPHeaderTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		want := fmt.Sprintf("cached-%d", i)
		pkt := append(append([]byte(nil), header...), want...)
		if _, err := client.WriteTo(pkt, relay); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 1500)
		n, _, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		gotTarget, payload, err := splitUDPDatagram(buf[:n])
		if err != nil || gotTarget != target || string(payload) != want {
			t.Fatalf("round %d: target=%q payload=%q err=%v", i, gotTarget, payload, err)
		}
	}
}
