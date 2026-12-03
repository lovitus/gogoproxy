package utils

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestParseUpstreamEndpointSchemesAndQuery(t *testing.T) {
	cert := base64.StdEncoding.EncodeToString([]byte("cert"))
	key := base64.StdEncoding.EncodeToString([]byte("key"))
	ca := base64.StdEncoding.EncodeToString([]byte("ca"))
	ep, err := ParseUpstreamEndpoint("https://u:p@example.com:443/path?parent-type=tls&parent-tls-single=true&timeout=1500&cert="+cert+"&key="+key+"&ca="+ca, "http")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "http" || ep.Addr != "example.com:443" ||
		ep.User != "u" || ep.Pass != "p" || !ep.TLS || !ep.TLSSingle || ep.Transport != "tls" ||
		ep.Timeout != 1500*time.Millisecond || string(ep.CertBytes) != "cert" || string(ep.KeyBytes) != "key" || string(ep.CABytes) != "ca" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestParseUpstreamEndpointProtocolAliases(t *testing.T) {
	tests := map[string]struct {
		proto     string
		transport string
		single    bool
	}{
		"http://127.0.0.1:8080":       {"http", "", false},
		"https://127.0.0.1:8080":      {"http", "", true},
		"https2://127.0.0.1:8080":     {"http", "", false},
		"socks5://127.0.0.1:1080":     {"socks", "", false},
		"socks5s://127.0.0.1:1080":    {"socks", "", true},
		"httpws://127.0.0.1:8080/ws":  {"http", "ws", false},
		"httptcps://127.0.0.1:8080":   {"http", "tcps", false},
		"socks5tcps://127.0.0.1:1080": {"socks", "tcps", false},
		"socks5wss://127.0.0.1:1080/": {"socks", "wss", false},
	}
	for raw, want := range tests {
		ep, err := ParseUpstreamEndpoint(raw, "http")
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if ep.Proto != want.proto || ep.Transport != want.transport || ep.TLSSingle != want.single {
			t.Fatalf("%s => %+v, want proto=%s transport=%s single=%v", raw, ep, want.proto, want.transport, want.single)
		}
	}
}

func TestParseDynamicWebSocketUpstreamPreservesPathAndCipher(t *testing.T) {
	ep, err := ParseUpstreamEndpoint("http://example.com:8080/tunnel?parent-type=wss&parent-ws-method=aes-256-cfb&parent-ws-password=secret", "http")
	if err != nil {
		t.Fatal(err)
	}
	cipher := (WSCipherConfig{}).WithQuery(ep.RawQuery)
	if ep.Transport != "wss" || ep.Addr != "example.com:8080/tunnel" || cipher.Method != "aes-256-cfb" || cipher.Password != "secret" {
		t.Fatal("incorrect WebSocket dial address or local cipher")
	}
}

func TestSelectUpstreamList(t *testing.T) {
	got := SelectUpstream(" ; http://a:1 ; http://b:2 ")
	if got != "http://a:1" && got != "http://b:2" {
		t.Fatalf("SelectUpstream returned %q", got)
	}
	if _, got := SplitUpstreamWeight("http://a:1?weight=3"); got != 3 {
		t.Fatalf("weight query = %d, want 3", got)
	}
	if _, got := SplitUpstreamWeight("http://a:1#4"); got != 4 {
		t.Fatalf("weight fragment = %d, want 4", got)
	}
}
