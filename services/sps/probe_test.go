package sps

import (
	"net"
	"testing"
	"time"
)

func TestLooksLikeHTTPProbeRequiresFullMethod(t *testing.T) {
	if looksLikeHTTPProbe([]byte("G")) {
		t.Fatal("single uppercase byte must not be classified as HTTP")
	}
	if looksLikeHTTPProbe([]byte("GARBAGE-IV-BYTES")) {
		t.Fatal("uppercase non-method bytes must not be classified as HTTP")
	}
	if !looksLikeHTTPProbe([]byte("CONNECT example.com:443 HTTP/1.1\r\n")) {
		t.Fatal("CONNECT request was not classified as HTTP")
	}
	if !looksLikeHTTPProbe([]byte("GET / HTTP/1.1\r\n")) {
		t.Fatal("GET request was not classified as HTTP")
	}
}

func TestLooksLikeSOCKS5ProbeRequiresCompleteGreeting(t *testing.T) {
	if looksLikeSOCKS5Probe([]byte{0x05}) {
		t.Fatal("single 0x05 byte must not be classified as SOCKS5")
	}
	if looksLikeSOCKS5Probe([]byte{0x05, 0x02, 0x00}) {
		t.Fatal("truncated SOCKS5 greeting must not be classified as SOCKS5")
	}
	if !looksLikeSOCKS5Probe([]byte{0x05, 0x02, 0x00, 0x02}) {
		t.Fatal("complete SOCKS5 greeting was not classified as SOCKS5")
	}
}

func TestClassifyProtocolProbe(t *testing.T) {
	tests := []struct {
		name  string
		probe []byte
		want  probeDecision
	}{
		{name: "partial HTTP", probe: []byte("GE"), want: probeNeedMore},
		{name: "HTTP", probe: []byte("GET "), want: probeHTTP},
		{name: "partial SOCKS", probe: []byte{0x05, 0x01}, want: probeNeedMore},
		{name: "SOCKS", probe: []byte{0x05, 0x01, 0x00}, want: probeSOCKS},
		{name: "maximum SOCKS greeting is incomplete", probe: []byte{0x05, 0xff}, want: probeNeedMore},
		{name: "other", probe: []byte{0x13}, want: probeOther},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyProtocolProbe(test.probe); got != test.want {
				t.Fatalf("classifyProtocolProbe(%x) = %v, want %v", test.probe, got, test.want)
			}
		})
	}
}

func TestClassifyProtocolProbeAcceptsRFCMaximumMethods(t *testing.T) {
	probe := make([]byte, 2+255)
	probe[0] = 0x05
	probe[1] = 0xff
	for i := 2; i < len(probe); i++ {
		probe[i] = byte(i)
	}
	if got := classifyProtocolProbe(probe); got != probeSOCKS {
		t.Fatalf("classifyProtocolProbe(max methods) = %v, want SOCKS", got)
	}
}

func TestReadProtocolProbeHandlesFragmentedHTTPAndSOCKS(t *testing.T) {
	for _, probe := range [][]byte{[]byte("CONNECT "), {0x05, 0x02, 0x00, 0x02}} {
		server, client := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer client.Close()
			for _, b := range probe {
				if _, err := client.Write([]byte{b}); err != nil {
					return
				}
			}
		}()

		server.SetReadDeadline(time.Now().Add(time.Second))
		got, err := readProtocolProbe(server, true)
		server.Close()
		<-done
		if err != nil {
			t.Fatalf("readProtocolProbe(%x): %v", probe, err)
		}
		if string(got) != string(probe) {
			t.Fatalf("readProtocolProbe() = %x, want %x", got, probe)
		}
	}
}
