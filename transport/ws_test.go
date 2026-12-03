package transport

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"goproxy/utils"
)

func TestWSDialURLPreservesPathAndQuery(t *testing.T) {
	tests := map[string]string{
		"example.com:8080":          "ws://example.com:8080/",
		"example.com:8080/ws":       "ws://example.com:8080/ws",
		"example.com:8080/ws?x=1":   "ws://example.com:8080/ws?x=1",
		"wss://example.com:8443/ws": "wss://example.com:8443/ws",
	}
	for input, want := range tests {
		got := wsDialURL("ws", input)
		if got != want {
			t.Fatalf("wsDialURL(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestWSSListenerAndDialerUseConfiguredTLS(t *testing.T) {
	certPEM, keyPEM := testWSSCertificate(t)
	listenerFactory, err := NewListener(Options{Type: "wss", TLSSingle: true, CertBytes: certPEM, KeyBytes: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenerFactory.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer conn.Close()
		_, err = io.CopyN(conn, conn, 4)
		accepted <- err
	}()
	dialer, err := NewDialer(Options{Type: "wss", TLSSingle: true, CABytes: certPEM, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}
}

func TestWSCipherQueryRoundTrip(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenerFactory, err := NewListener(Options{Type: "ws", WSCipher: utils.WSCipherConfig{Method: "aes-192-cfb", Password: "password"}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := listenerFactory.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		data := make([]byte, 6)
		if _, err := io.ReadFull(conn, data); err != nil {
			serverErr <- err
			return
		}
		_, err = conn.Write(data)
		serverErr <- err
	}()
	dialer, err := NewDialer(Options{Type: "ws", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(ctx, listener.Addr().String()+"/encrypted?m=aes-192-cfb&k=password")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 6)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "secret" {
		t.Fatalf("response = %q", response)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestWSCipherAliasesAndValidation(t *testing.T) {
	q := url.Values{"parent-ws-method": {"aes-256-cfb"}, "parent-ws-password": {"p"}}
	cfg := (utils.WSCipherConfig{}).WithQuery(q)
	spec, err := webSocketCipher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Method != "aes-256-cfb" || cfg.Password != "p" {
		t.Fatal("incorrect cipher configuration")
	}
	if _, err := webSocketCipher(utils.WSCipherConfig{Method: "aes-128-gcm", Password: "p"}); err == nil {
		t.Fatal("expected a method outside the v15.2 WS cipher table to be rejected")
	}
}

func testWSSCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}
