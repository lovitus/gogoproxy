package p2p

import (
	"crypto/sha1"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v4"
	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/crypto/pbkdf2"
)

func TestHolePunchLocalPeers(t *testing.T) {
	portA := freeUDPPort(t)
	portB := freeUDPPort(t)

	type result struct {
		conn net.Conn
		err  error
	}
	chA := make(chan result, 1)
	chB := make(chan result, 1)

	go func() {
		conn, err := HolePunch(portA, net.JoinHostPort("127.0.0.1", itoa(portB)), 2*time.Second)
		chA <- result{conn: conn, err: err}
	}()
	go func() {
		conn, err := HolePunch(portB, net.JoinHostPort("127.0.0.1", itoa(portA)), 2*time.Second)
		chB <- result{conn: conn, err: err}
	}()

	a := <-chA
	b := <-chB
	if a.err != nil {
		t.Fatalf("peer A hole punch: %v", a.err)
	}
	if b.err != nil {
		t.Fatalf("peer B hole punch: %v", b.err)
	}
	defer a.conn.Close()
	defer b.conn.Close()

	_ = a.conn.SetDeadline(time.Now().Add(time.Second))
	_ = b.conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := a.conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write peer A: %v", err)
	}
	buf := make([]byte, 32)
	n, err := b.conn.Read(buf)
	if err != nil {
		t.Fatalf("read peer B: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("peer B got %q", string(buf[:n]))
	}
}

func TestKCPRepliesToLatePunch(t *testing.T) {
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	receiver, err := net.ListenUDP("udp4", local)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	peer, err := net.ListenUDP("udp4", local)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	session, err := NewKCPConn(&Conn{UDPConn: receiver, remote: peer.LocalAddr().(*net.UDPAddr)}, "fixture", 17)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteToUDP(ping, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	n, from, err := peer.ReadFromUDP(buf[:])
	if err != nil || from.String() != receiver.LocalAddr().String() || string(buf[:n]) != string(pong) {
		t.Fatalf("late punch reply from %v, payload %x, error %v", from, buf[:n], err)
	}
}

func TestPunchKCPLocalPeers(t *testing.T) {
	aPuncher, err := Prepare(0)
	if err != nil {
		t.Fatalf("prepare A: %v", err)
	}
	defer aPuncher.Close()
	bPuncher, err := Prepare(0)
	if err != nil {
		t.Fatalf("prepare B: %v", err)
	}
	defer bPuncher.Close()

	type result struct {
		conn net.Conn
		err  error
	}
	chA := make(chan result, 1)
	chB := make(chan result, 1)
	addrA := aPuncher.AdvertiseAddr("127.0.0.1:1")
	addrB := bPuncher.AdvertiseAddr("127.0.0.1:1")
	conv := ConversationID(addrA, addrB, "secret")
	go func() {
		conn, err := aPuncher.PunchKCP(addrB, "secret", conv, 2*time.Second)
		chA <- result{conn: conn, err: err}
	}()
	go func() {
		conn, err := bPuncher.PunchKCP(addrA, "secret", conv, 2*time.Second)
		chB <- result{conn: conn, err: err}
	}()

	a := <-chA
	b := <-chB
	if a.err != nil {
		t.Fatalf("peer A kcp punch: %v", a.err)
	}
	if b.err != nil {
		t.Fatalf("peer B kcp punch: %v", b.err)
	}
	defer a.conn.Close()
	defer b.conn.Close()

	_ = a.conn.SetDeadline(time.Now().Add(time.Second))
	_ = b.conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := a.conn.Write([]byte("kcp hello")); err != nil {
		t.Fatalf("write peer A kcp: %v", err)
	}
	buf := make([]byte, 64)
	n, err := b.conn.Read(buf)
	if err != nil {
		t.Fatalf("read peer B kcp: %v", err)
	}
	if string(buf[:n]) != "kcp hello" {
		t.Fatalf("peer B got %q", string(buf[:n]))
	}
}

func TestKCPInteroperatesWithOfficialGoProxyKeyDerivation(t *testing.T) {
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverUDP.Close()
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()

	serverConn := &Conn{UDPConn: serverUDP, remote: clientUDP.LocalAddr().(*net.UDPAddr)}
	clientConn := &Conn{UDPConn: clientUDP, remote: serverUDP.LocalAddr().(*net.UDPAddr)}
	const key = "official-compat"
	const conv = 31
	pass := pbkdf2.Key([]byte(key), []byte("snail007-goproxy"), 4096, 32, sha1.New)
	block, err := kcp.NewAESBlockCrypt(pass)
	if err != nil {
		t.Fatal(err)
	}
	official, err := kcp.NewConn4(conv, serverConn.RemoteAddr(), block, 10, 3, false, filteredPacketConn{serverConn})
	if err != nil {
		t.Fatal(err)
	}
	defer official.Close()
	official.SetStreamMode(true)
	official.SetWriteDelay(false)
	official.SetNoDelay(1, 20, 2, 1)
	official.SetWindowSize(1024, 1024)
	official.SetMtu(1350)

	candidate, err := NewKCPConn(clientConn, key, conv)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	deadline := time.Now().Add(2 * time.Second)
	if err := candidate.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := official.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	const payload = "official KCP key derivation"
	if _, err := candidate.Write([]byte(payload)); err != nil {
		t.Fatalf("candidate write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(official, got); err != nil {
		t.Fatalf("official read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("official read %q, want %q", got, payload)
	}
}

func TestPuncherDiscoverAddrUsesSameSocket(t *testing.T) {
	stunAddr, stop := startLocalSTUNServer(t, reflectPeer)
	defer stop()

	puncher, err := Prepare(0)
	if err != nil {
		t.Fatalf("prepare puncher: %v", err)
	}
	defer puncher.Close()

	mapped, err := puncher.DiscoverAddr(stunAddr, time.Second)
	if err != nil {
		t.Fatalf("discover addr: %v", err)
	}
	local := puncher.LocalAddr().(*net.UDPAddr)
	if mapped.Port != local.Port || !mapped.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("mapped addr = %s, local addr = %s", mapped, local)
	}

	advertised := puncher.AdvertiseAddrWithSTUN("8.8.8.8:53", stunAddr, time.Second)
	if advertised != mapped.String() {
		t.Fatalf("advertised = %q, mapped = %q", advertised, mapped.String())
	}
}

func TestAdvertiseAddrWithSTUNSkipsPrivatePeers(t *testing.T) {
	stunAddr, stop := startLocalSTUNServer(t, reflectPeer)
	defer stop()

	puncher, err := Prepare(0)
	if err != nil {
		t.Fatalf("prepare puncher: %v", err)
	}
	defer puncher.Close()

	advertised := puncher.AdvertiseAddrWithSTUN("127.0.0.1:1", stunAddr, time.Second)
	if advertised != puncher.AdvertiseAddr("127.0.0.1:1") {
		t.Fatalf("advertised private peer addr = %q", advertised)
	}
}

func TestDiscoverAddrHandlesSTUNBindingResponses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		kind      stun.MessageType
		attr      stun.Setter
		wantError string
	}{
		{"zero-port", stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv4(192, 0, 2, 23)}, "unicast UDP"},
		{"unspecified", stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv4zero, Port: 12345}, "unicast UDP"},
		{"multicast", stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv4(239, 0, 0, 1), Port: 12345}, "unicast UDP"},
		{"broadcast", stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv4bcast, Port: 12345}, "unicast UDP"},
		{"ipv6-over-udp4", stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv6loopback, Port: 12345}, "IPv4"},
		{"server-error", stun.BindingError, stun.CodeBadRequest, "400"},
		{"reserved-byte", stun.BindingSuccess, stun.RawAttribute{Type: stun.AttrXORMappedAddress,
			Value: []byte{0x80, 1, 0x11, 0x2b, 0xe1, 0x12, 0xa6, 0x55}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, stop := startLocalSTUNServer(t, func(req *stun.Message, _ *net.UDPAddr) *stun.Message {
				return stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), tc.kind, tc.attr)
			})
			defer stop()
			p, err := Prepare(0)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			mapped, err := p.DiscoverAddr(server, time.Second)
			if tc.wantError != "" {
				if mapped != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("mapped %v, error %v, want %s", mapped, err, tc.wantError)
				}
			} else if err != nil || mapped == nil || mapped.String() != "192.0.2.23:12345" {
				t.Fatalf("mapped %v, error %v", mapped, err)
			}
		})
	}
}

func reflectPeer(req *stun.Message, peer *net.UDPAddr) *stun.Message {
	return stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
		&stun.XORMappedAddress{IP: peer.IP, Port: peer.Port})
}

func startLocalSTUNServer(t *testing.T, respond func(*stun.Message, *net.UDPAddr) *stun.Message) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen local STUN: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg := stun.New()
			if err := stun.Decode(buf[:n], msg); err != nil {
				continue
			}
			resp := respond(msg, addr)
			_, _ = conn.WriteToUDP(resp.Raw, addr)
		}
	}()
	return conn.LocalAddr().String(), func() {
		_ = conn.Close()
		<-done
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("free UDP port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
