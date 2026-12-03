package sps

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"goproxy/utils"
)

func TestSPSUpstreamSOCKSRejectsMalformedHandshake(t *testing.T) {
	tests := []struct {
		name   string
		server func(net.Conn)
	}{
		{
			name: "invalid greeting version",
			server: func(conn net.Conn) {
				spsReadExactly(t, conn, 3)
				_, _ = conn.Write([]byte{0x04, 0x00})
			},
		},
		{
			name: "unoffered auth method",
			server: func(conn net.Conn) {
				spsReadExactly(t, conn, 3)
				_, _ = conn.Write([]byte{0x05, 0x02})
			},
		},
		{
			name: "nonzero reserved byte",
			server: func(conn net.Conn) {
				spsReadExactly(t, conn, 3)
				_, _ = conn.Write([]byte{0x05, 0x00})
				spsReadExactly(t, conn, 18)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0, 0})
			},
		},
		{
			name: "empty bound domain",
			server: func(conn net.Conn) {
				spsReadExactly(t, conn, 3)
				_, _ = conn.Write([]byte{0x05, 0x00})
				spsReadExactly(t, conn, 18)
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x03, 0x00})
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

func TestHTTPProxyTargetNormalizesIPv6AndRejectsInvalidAuthority(t *testing.T) {
	tests := []struct {
		name string
		req  *http.Request
		want string
	}{
		{name: "connect IPv6", req: &http.Request{Method: http.MethodConnect, Host: "[::1]"}, want: "[::1]:443"},
		{name: "HTTP domain", req: &http.Request{Method: http.MethodGet, Host: "example.com"}, want: "example.com:80"},
		{name: "HTTPS absolute URL", req: &http.Request{Method: http.MethodGet, Host: "example.com", URL: &url.URL{Scheme: "https"}}, want: "example.com:443"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := utils.HTTPProxyTarget(test.req)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("target = %q, want %q", got, test.want)
			}
		})
	}
	for _, authority := range []string{"", "example.com:0", "example.com:80\r\nX-Test: value", "not:an:ip"} {
		if _, err := utils.NormalizeHTTPAuthority(authority, 0); err == nil {
			t.Fatalf("normalizeAuthority(%q) succeeded", authority)
		}
	}
}

func TestBoundedHTTPReaderRejectsOversizeAndPreservesTunnelPayload(t *testing.T) {
	if _, err := utils.BufferedProxyRequest(strings.NewReader("GET / HTTP/1.1\r\nX-Long: 1234567890\r\n\r\n"), 24); err == nil {
		t.Fatal("accepted oversized HTTP headers")
	}
	reader, err := utils.BufferedProxyRequest(strings.NewReader("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\npayload"), 1024)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.ReadRequest(reader)
	if err != nil {
		t.Fatal(err)
	}
	if request.Body != nil {
		defer request.Body.Close()
	}
	if got := string(spsReadExactly(t, reader, len("payload"))); got != "payload" {
		t.Fatalf("buffered tunnel payload = %q", got)
	}
}

func TestSPSWriteSocksReplyEncodesIPv6(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	errCh := make(chan error, 1)
	go func() {
		errCh <- writeSocksReply(server, 0x00, &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443})
	}()
	reply := spsReadExactly(t, client, 22)
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	if reply[3] != 0x04 || !net.IP(reply[4:20]).Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("reply = %x", reply)
	}
	if got := binary.BigEndian.Uint16(reply[20:]); got != 443 {
		t.Fatalf("port = %d, want 443", got)
	}
}

func TestSPSEncodeSocksAddressUsesNativeIPTypes(t *testing.T) {
	for _, test := range []struct {
		host string
		atyp byte
		len  int
	}{{"127.0.0.1", 0x01, 5}, {"2001:db8::1", 0x04, 17}, {"example.com", 0x03, 13}} {
		encoded, err := encodeSocksAddress(test.host)
		if err != nil {
			t.Fatal(err)
		}
		if encoded[0] != test.atyp || len(encoded) != test.len {
			t.Fatalf("encodeSocksAddress(%q) = %x", test.host, encoded)
		}
	}
}

func TestSPSSOCKSConnectSupportsIPv6Target(t *testing.T) {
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

	_, addr := startSPSTestService(t, Config{})
	conn := dialSPSSocks(t, addr)
	defer conn.Close()
	targetAddr := target.Addr().(*net.TCPAddr)
	request := []byte{0x05, 0x01, 0x00, 0x04}
	request = append(request, targetAddr.IP.To16()...)
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, uint16(targetAddr.Port))
	request = append(request, port...)
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	replyHeader := spsReadExactly(t, conn, 4)
	if replyHeader[1] != 0x00 || replyHeader[3] != 0x04 {
		t.Fatalf("CONNECT reply = %x", replyHeader)
	}
	boundHost, err := readSocksAddr(conn, replyHeader[3])
	if err != nil {
		t.Fatal(err)
	}
	boundPort := binary.BigEndian.Uint16(spsReadExactly(t, conn, 2))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := string(spsReadExactly(t, conn, 4)); got != "ping" {
		t.Fatalf("echo = %q", got)
	}
	peer := <-clientAtTarget
	if !peer.IP.Equal(net.ParseIP(boundHost)) || peer.Port != int(boundPort) {
		t.Fatalf("bound address = [%s]:%d, target observed %s", boundHost, boundPort, peer)
	}
}

func TestSPSUDPFramingRejectsFragmentsAndZeroPort(t *testing.T) {
	for _, packet := range [][]byte{
		{0, 0, 1, 1, 127, 0, 0, 1, 0, 53},
		{0, 0, 0, 1, 127, 0, 0, 1, 0, 0},
	} {
		if _, _, err := splitSocksUDPPacket(packet); err == nil {
			t.Fatalf("accepted invalid UDP packet %x", packet)
		}
	}
	if _, err := buildSocksUDPHeaderTarget("example.com:0"); err == nil {
		t.Fatal("accepted UDP target port 0")
	}
}

func TestSPSRejectsNegativeTimeouts(t *testing.T) {
	if _, err := New(Config{Timeout: -time.Second}); err == nil {
		t.Fatal("accepted negative timeout")
	}
	if _, err := New(Config{UDPIdle: -time.Second}); err == nil {
		t.Fatal("accepted negative UDP idle timeout")
	}
}

func TestSPSParentSOCKSHandshakeHonorsTimeout(t *testing.T) {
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

	_, addr := startSPSTestService(t, Config{
		ParentAddrs: []string{"socks5://" + parent.Addr().String()},
		Timeout:     100 * time.Millisecond,
	})
	conn := dialSPSSocks(t, addr)
	defer conn.Close()
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len("example.com"))}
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
	if err == nil && n > 1 && reply[1] == 0x00 {
		t.Fatalf("unexpected successful reply %x", reply[:n])
	}
}

func TestSPSStopClosesActiveConnections(t *testing.T) {
	svc, addr := startSPSTestService(t, Config{})
	conn := dialSPSSocks(t, addr)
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

func spsReadExactly(t *testing.T, reader io.Reader, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := io.ReadFull(reader, data); err != nil {
		t.Fatal(err)
	}
	return data
}
