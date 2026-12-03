package cmd

import (
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v4"
)

func TestNormalizeToolsAction(t *testing.T) {
	cases := map[string]string{
		"nattype":    "nattype",
		"nat":        "nattype",
		"nat-type":   "nattype",
		"port":       "port",
		"check-port": "port",
		"ip":         "ip",
		"out-ip":     "ip",
		"  NAT  ":    "nattype",
	}
	for in, want := range cases {
		if got := normalizeToolsAction(in); got != want {
			t.Fatalf("normalizeToolsAction(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRunToolsPortValidatesArguments(t *testing.T) {
	for _, tc := range []struct {
		host    string
		port    int
		timeout time.Duration
	}{
		{host: "", port: 80, timeout: time.Second},
		{host: "127.0.0.1", port: 0, timeout: time.Second},
		{host: "127.0.0.1", port: 65536, timeout: time.Second},
		{host: "127.0.0.1", port: 80, timeout: 0},
	} {
		if err := runToolsPort(tc.host, tc.port, tc.timeout); err == nil {
			t.Fatalf("runToolsPort(%q, %d, %v) accepted invalid input", tc.host, tc.port, tc.timeout)
		}
	}
}

func TestNewSTUNConnBindsSelectedRouteIP(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	conn, err := newSTUNConn(server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.close()
	local := conn.conn.LocalAddr().(*net.UDPAddr)
	if local.IP.IsUnspecified() || !local.IP.IsLoopback() {
		t.Fatalf("STUN socket bound to %s, want selected loopback route", local)
	}
}

func TestDetectNATTypeRecognizesNoNAT(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		n, clientAddr, err := server.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		request := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if err := request.Decode(); err != nil {
			done <- err
			return
		}
		response, err := stun.Build(
			stun.NewTransactionIDSetter(request.TransactionID),
			stun.BindingSuccess,
			&stun.XORMappedAddress{IP: clientAddr.IP, Port: clientAddr.Port},
		)
		if err != nil {
			done <- err
			return
		}
		_, err = server.WriteToUDP(response.Raw, clientAddr)
		done <- err
	}()

	result, err := detectNATType(server.LocalAddr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if result.mapping != "endpoint independent (no NAT)" {
		t.Fatalf("mapping = %q", result.mapping)
	}
	if result.external == "" {
		t.Fatal("missing external address")
	}
}
