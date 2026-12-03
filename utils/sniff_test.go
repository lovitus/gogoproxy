package utils

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestSniffHTTPHost(t *testing.T) {
	got := SniffDomain([]byte("GET / HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: x\r\n\r\nbody"))
	if got != "example.com:8080" {
		t.Fatalf("got %q", got)
	}
}

func TestSniffTLSSNI(t *testing.T) {
	hello := captureClientHello(t, "www.example.org")
	if got := SniffDomain(hello); got != "www.example.org" {
		t.Fatalf("got %q", got)
	}
}

func TestSniffTLSSNIAcrossRecords(t *testing.T) {
	hello := captureClientHello(t, "split.example.org")
	payload := hello[5:]
	cut := len(payload) / 2
	fragmented := appendTLSRecord(nil, hello[1:3], payload[:cut])
	fragmented = appendTLSRecord(fragmented, hello[1:3], payload[cut:])
	got, complete := SniffTLSClientHello(fragmented)
	if !complete || got != "split.example.org" {
		t.Fatalf("got %q, complete=%v", got, complete)
	}
}

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		tlsClient := tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) //nolint:gosec
		errCh <- tlsClient.Handshake()
	}()
	buf := make([]byte, 64*1024)
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
	_ = client.Close()
	<-errCh
	return append([]byte(nil), buf[:n]...)
}

func appendTLSRecord(dst []byte, version, payload []byte) []byte {
	header := []byte{0x16, version[0], version[1], 0, 0}
	binary.BigEndian.PutUint16(header[3:], uint16(len(payload)))
	dst = append(dst, header...)
	return append(dst, payload...)
}
