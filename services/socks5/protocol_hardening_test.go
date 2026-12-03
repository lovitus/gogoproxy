package socks5

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSocks5ConnectAuthRejectsMalformedUpstream(t *testing.T) {
	tests := []struct {
		name   string
		server func(net.Conn)
	}{
		{
			name: "invalid greeting version",
			server: func(conn net.Conn) {
				readExactly(t, conn, 3)
				_, _ = conn.Write([]byte{0x04, noAuth})
			},
		},
		{
			name: "unoffered auth method",
			server: func(conn net.Conn) {
				readExactly(t, conn, 3)
				_, _ = conn.Write([]byte{socks5Ver, userPassAuth})
			},
		},
		{
			name: "nonzero reserved byte",
			server: func(conn net.Conn) {
				readExactly(t, conn, 3)
				_, _ = conn.Write([]byte{socks5Ver, noAuth})
				readExactly(t, conn, 18)
				_, _ = conn.Write([]byte{socks5Ver, repSuccess, 0x01, atypIPv4, 0, 0, 0, 0, 0, 0})
			},
		},
		{
			name: "empty bound domain",
			server: func(conn net.Conn) {
				readExactly(t, conn, 3)
				_, _ = conn.Write([]byte{socks5Ver, noAuth})
				readExactly(t, conn, 18)
				_, _ = conn.Write([]byte{socks5Ver, repSuccess, 0x00, atypDomain, 0x00})
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			_ = server.SetDeadline(time.Now().Add(time.Second))
			errCh := make(chan error, 1)
			go func() {
				_, err := socks5ConnectAuth(client, "example.com:443", "", "")
				errCh <- err
			}()
			test.server(server)
			if err := <-errCh; err == nil {
				t.Fatal("accepted malformed upstream handshake")
			} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				t.Fatalf("malformed handshake waited for a timeout: %v", err)
			}
		})
	}
}

func TestSendReplyEncodesIPv6BoundAddress(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sendReply(server, repSuccess, &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443})
	}()
	reply := readExactly(t, client, 22)
	<-done
	if reply[3] != atypIPv6 || !net.IP(reply[4:20]).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("IPv6 reply = %x", reply)
	}
	if got := binary.BigEndian.Uint16(reply[20:]); got != 443 {
		t.Fatalf("bound port = %d, want 443", got)
	}
}

func TestEncodeSocksAddressUsesNativeIPTypes(t *testing.T) {
	for _, test := range []struct {
		host string
		atyp byte
		len  int
	}{{"127.0.0.1", atypIPv4, 5}, {"2001:db8::1", atypIPv6, 17}, {"example.com", atypDomain, 13}} {
		encoded, err := encodeSocksAddress(test.host)
		if err != nil {
			t.Fatal(err)
		}
		if encoded[0] != test.atyp || len(encoded) != test.len {
			t.Fatalf("encodeSocksAddress(%q) = %x", test.host, encoded)
		}
	}
}

func TestSOCKSConnectSupportsIPv6Target(t *testing.T) {
	target, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer target.Close()
	clientAtTarget := make(chan *net.TCPAddr, 1)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		clientAtTarget <- conn.RemoteAddr().(*net.TCPAddr)
		_, _ = io.Copy(conn, conn)
	}()

	svc, addr := startSocksUDPService(t, Config{})
	_ = svc
	conn := dialSocksNoAuth(t, addr)
	defer conn.Close()
	targetAddr := target.Addr().(*net.TCPAddr)
	request := []byte{socks5Ver, cmdConnect, 0x00, atypIPv6}
	request = append(request, targetAddr.IP.To16()...)
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, uint16(targetAddr.Port))
	request = append(request, port...)
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	replyHeader := readExactly(t, conn, 4)
	if replyHeader[1] != repSuccess || replyHeader[3] != atypIPv6 {
		t.Fatalf("CONNECT reply = %x", replyHeader)
	}
	boundHost, err := readAddr(conn, replyHeader[3])
	if err != nil {
		t.Fatal(err)
	}
	boundPort := binary.BigEndian.Uint16(readExactly(t, conn, 2))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := string(readExactly(t, conn, 4)); got != "ping" {
		t.Fatalf("echo = %q", got)
	}
	peer := <-clientAtTarget
	if !peer.IP.Equal(net.ParseIP(boundHost)) || peer.Port != int(boundPort) {
		t.Fatalf("bound address = [%s]:%d, target observed %s", boundHost, boundPort, peer)
	}
}

func TestSocksRejectsNegativeTimeouts(t *testing.T) {
	if _, err := New(Config{Timeout: -time.Second}); err == nil {
		t.Fatal("accepted negative timeout")
	}
	if _, err := New(Config{UDPIdle: -time.Second}); err == nil {
		t.Fatal("accepted negative UDP idle timeout")
	}
}

func TestParentSOCKSHandshakeHonorsTimeout(t *testing.T) {
	parent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		_ = parent.Close()
	})
	go func() {
		for {
			conn, err := parent.Accept()
			if err != nil {
				return
			}
			go func() {
				<-stop
				_ = conn.Close()
			}()
		}
	}()

	_, addr := startSocksUDPService(t, Config{
		ParentAddrs: []string{parent.Addr().String()},
		Always:      true,
		Timeout:     100 * time.Millisecond,
	})
	conn := dialSocksNoAuth(t, addr)
	defer conn.Close()
	request := []byte{socks5Ver, cmdConnect, 0x00, atypDomain, byte(len("example.com"))}
	request = append(request, "example.com"...)
	request = append(request, 0, 80)
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	reply := make([]byte, 10)
	n, err := conn.Read(reply)
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("parent SOCKS handshake did not time out")
	}
	if err == nil && n > 1 && reply[1] == repSuccess {
		t.Fatalf("unexpected successful reply %x", reply[:n])
	}
}

func TestSocksStopClosesActiveConnections(t *testing.T) {
	svc, addr := startSocksUDPService(t, Config{})
	conn := dialSocksNoAuth(t, addr)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	svc.Stop()
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("active connection remained open after Stop")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("Stop did not close active connection")
	}
}

func readExactly(t *testing.T, reader io.Reader, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatal(err)
	}
	return data
}
