package trojan

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
)

type limitedWriteConn struct {
	net.Conn
	max int
}

func (c *limitedWriteConn) Write(p []byte) (int, error) {
	if len(p) > c.max {
		p = p[:c.max]
	}
	return c.Conn.Write(p)
}

func TestDialTLSWritesTrojanHeader(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	errCh := make(chan error, 1)
	go func() { errCh <- DialTLS(client, "example.com:443", "secret") }()
	hash := sha256.Sum224([]byte("secret"))
	want, err := buildHeader(hex.EncodeToString(hash[:]), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("header = %x, want %x", got, want)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestBuildHeaderAddressTypesAndValidation(t *testing.T) {
	for _, target := range []string{"127.0.0.1:80", "[2001:db8::1]:443", "example.com:53"} {
		if _, err := buildHeader(strings.Repeat("a", 56), target); err != nil {
			t.Errorf("buildHeader(%q): %v", target, err)
		}
	}
	if _, err := buildHeader(strings.Repeat("a", 56), "missing-port"); err == nil {
		t.Fatal("expected invalid target error")
	}
	if _, err := buildHeader(strings.Repeat("a", 56), strings.Repeat("a", 256)+":443"); err == nil {
		t.Fatal("expected overlong domain error")
	}
	for _, target := range []string{"example.com:0", "example.com:80junk", "example.com:65536"} {
		if _, err := buildHeader(strings.Repeat("a", 56), target); err == nil {
			t.Fatalf("buildHeader(%q) succeeded", target)
		}
	}
}

func TestDialTLSHandlesShortWrites(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	want, err := buildHeader(hex.EncodeToString(sha256Sum224("secret")), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- DialTLS(&limitedWriteConn{Conn: client, max: 3}, "example.com:443", "secret")
	}()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("header = %x, want %x", got, want)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestTLSConfigRequiresTLS12(t *testing.T) {
	if got := NewTLSConfig("example.com").MinVersion; got != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", got)
	}
}

func sha256Sum224(value string) []byte {
	sum := sha256.Sum224([]byte(value))
	return sum[:]
}
