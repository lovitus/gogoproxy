package sps

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseParentEndpoint(t *testing.T) {
	tests := []struct {
		raw        string
		wantProto  string
		wantAddr   string
		wantUser   string
		wantPass   string
		wantTLS    bool
		wantSingle bool
		wantTrans  string
	}{
		{"127.0.0.1:8080", "http", "127.0.0.1:8080", "", "", false, false, ""},
		{"http://user:pass@127.0.0.1:8080", "http", "127.0.0.1:8080", "user", "pass", false, false, ""},
		{"https://127.0.0.1:8443", "http", "127.0.0.1:8443", "", "", true, true, ""},
		{"https2://127.0.0.1:8443", "http", "127.0.0.1:8443", "", "", true, false, ""},
		{"socks5://u:p@127.0.0.1:1080", "socks", "127.0.0.1:1080", "u", "p", false, false, ""},
		{"socks5s://127.0.0.1:1080", "socks", "127.0.0.1:1080", "", "", true, true, ""},
		{"socks5s2://127.0.0.1:1080", "socks", "127.0.0.1:1080", "", "", true, false, ""},
		{"ss://aes-256-cfb:secret@127.0.0.1:8388", "ss", "127.0.0.1:8388", "aes-256-cfb", "secret", false, false, ""},
		{"httpws://u:p@example.com:8080/ws?m=aes&k=p", "http", "example.com:8080/ws", "u", "p", false, false, "ws"},
		{"httpwss://example.com:8443/ws", "http", "example.com:8443/ws", "", "", false, false, "wss"},
		{"socks5ws://example.com:8080/ws", "socks", "example.com:8080/ws", "", "", false, false, "ws"},
		{"socks5wss://example.com:8443/ws", "socks", "example.com:8443/ws", "", "", false, false, "wss"},
		{"trojan://:secret@example.com:443", "trojan", "example.com:443", "", "secret", true, false, ""},
		{"vmess://:uuid@example.com:443", "vmess", "example.com:443", "", "uuid", false, false, ""},
		{"h2c://u:p@example.com:8080", "h2c", "example.com:8080", "u", "p", false, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, err := parseParentEndpoint(tt.raw, "http")
			if err != nil {
				t.Fatal(err)
			}
			if got.Proto != tt.wantProto || got.Addr != tt.wantAddr || got.user != tt.wantUser ||
				got.pass != tt.wantPass || got.TLS != tt.wantTLS || got.TLSSingle != tt.wantSingle ||
				got.Transport != tt.wantTrans {
				t.Fatalf("parseParentEndpoint() = %+v", got)
			}
		})
	}
}

func TestParseParentEndpointQueryOptions(t *testing.T) {
	cert := base64.StdEncoding.EncodeToString([]byte("cert"))
	key := base64.StdEncoding.EncodeToString([]byte("key"))
	ca := base64.StdEncoding.EncodeToString([]byte("ca"))
	got, err := parseParentEndpoint("https://example.com:443/path?parent-type=tls&parent-tls-single=true&timeout=1200&cert="+cert+"&key="+key+"&ca="+ca+"&luminati=true", "http")
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr != "example.com:443" || got.Transport != "tls" || !got.TLSSingle ||
		got.Timeout != 1200*time.Millisecond || string(got.CertBytes) != "cert" || string(got.KeyBytes) != "key" || string(got.CABytes) != "ca" || !got.luminati {
		t.Fatalf("unexpected endpoint: %+v", got)
	}
}

func TestSPSLuminatiModeIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{name: "flag", cfg: Config{Luminati: true}},
		{name: "later parent", cfg: Config{ParentAddrs: []string{"http://127.0.0.1:8080", "http://127.0.0.1:8081?luminati=1"}}},
		{name: "parent query", cfg: Config{ParentAddrs: []string{"http://127.0.0.1:8080?luminati=true"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := New(tc.cfg)
			if svc != nil {
				svc.Stop()
			}
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "luminati") || !strings.Contains(strings.ToLower(err.Error()), "unsupported") {
				t.Fatalf("New() error = %v, want an explicit unsupported luminati error", err)
			}
		})
	}
}

func TestParseParentEndpointDynamicWebSocketOptions(t *testing.T) {
	raw := "http://example.com:8080/tunnel?parent-type=ws&parent-ws-method=aes-256-cfb&parent-ws-password=secret"
	got, err := parseParentEndpoint(raw, "http")
	if err != nil {
		t.Fatal(err)
	}
	if got.Transport != "ws" || got.Addr != "example.com:8080/tunnel" || got.RawQuery.Get("parent-ws-method") != "aes-256-cfb" || got.RawQuery.Get("parent-ws-password") != "secret" {
		t.Fatal("incorrect WebSocket dial address or local cipher options")
	}
}

func TestParseParentEndpointNormalizesRawSocks5Default(t *testing.T) {
	got, err := parseParentEndpoint("127.0.0.1:1080", "socks5")
	if err != nil {
		t.Fatal(err)
	}
	if got.Proto != "socks" {
		t.Fatalf("protocol = %q, want socks", got.Proto)
	}
	if _, err := parseParentEndpoint("socks5://", "http"); err == nil {
		t.Fatal("accepted empty parent address")
	}
	if _, err := parseParentEndpoint("socks5://example.com", "http"); err == nil {
		t.Fatal("accepted parent address without a port")
	}
}

func TestSPSJumperEffectiveParentCarrier(t *testing.T) {
	const addr = "127.0.0.1:1080"
	const jumper = "http://127.0.0.1:1"
	requireRejection := func(t *testing.T, cfg Config, want string) {
		t.Helper()
		svc, err := New(cfg)
		if svc != nil {
			t.Cleanup(svc.Stop)
		}
		if svc != nil || err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(want)) {
			t.Fatalf("SPS startup error = %v, want error containing %q", err, want)
		}
	}
	for _, tc := range []struct {
		name, parentType, parent, reject string
		forceHTTP                        bool
	}{
		{"http-tcps-short", "tcp", "httptcps://" + addr, "tcps", false},
		{"socks-tcps-weighted", "tcp", "socks5tcps://" + addr + "#3", "tcps", false},
		{"explicit-tcps", "tcp", "http://" + addr + "?timeout=350&parent-type=tcps", "tcps", false},
		{"bare-inherits", "tcps", addr, "tcps", false},
		{"empty-pool-inherits", "kcp", "", "kcp", false},
		{"bare-query-overrides", "tcps", "[::1]:1080/path?next=https%3A%2F%2Fexample.org&parent-type=wss&w=2", "", false},
		{"short-ws-overrides", "kcp", "httpws://" + addr + "/path", "", false},
		{"query-overrides-wss", "tcp", "socks5wss://" + addr + "/path?parent-type=quic", "quic", false},
		{"tls-overrides", "kcp", "https://" + addr, "", false},
		{"native-h2", "tcps", "h2://" + addr + "?parent-type=quic", "", false},
		{"native-h2c", "tcp", "h2c://" + addr + "?parent-type=tcps", "", false},
		{"forced-http-flag", "tcp", "h2c://" + addr + "?parent-type=tcps", "luminati", true},
		{"forced-http-query", "tcp", "h2c://" + addr + "?parent-type=tcps&luminati=1", "luminati", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				LocalAddrs: []string{"127.0.0.1:0"}, ParentType: tc.parentType, ParentAddrs: []string{tc.parent},
				Jumper: jumper, Luminati: tc.forceHTTP,
			}
			if tc.reject == "" {
				startSPSTestService(t, cfg)
				return
			}
			requireRejection(t, cfg, tc.reject)
		})
	}

	t.Run("mixed-pool-before-heartbeat", func(t *testing.T) {
		ln, parent := parentHeartbeatListener(t, "127.0.0.1")
		requireRejection(t, Config{
			LocalAddrs: []string{"127.0.0.1:0"}, Jumper: jumper, ParentType: "tcp",
			ParentAddrs: []string{parent, "socks5tcps://" + parent},
		}, "tcps")
		if err := ln.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
			t.Fatal("parent received a connection for a rejected configuration")
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	})

	t.Run("tcp-override-through-jumper", func(t *testing.T) {
		origin := startTestEcho(t)
		_, parent := startSPSTestService(t, Config{})
		var jumps atomic.Int32
		jump := parentHeartbeatJumper(t, []string{parent}, nil, func(string) { jumps.Add(1) })
		svc, _ := startSPSTestService(t, Config{
			ParentType: "kcp", ParentAddrs: []string{"httptcps://" + parent + "?parent-type=tcp&w=2"}, Jumper: jump,
		})
		conn := dialTestSPS(t, svc)
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(parentHeartbeatWait)); err != nil {
			t.Fatal(err)
		}
		writeConnect(t, conn, origin)
		readConnectOK(t, conn)
		const payload = "through jumper and parent"
		if _, err := io.WriteString(conn, payload); err != nil {
			t.Fatal(err)
		}
		if got := string(spsReadExactly(t, conn, len(payload))); got != payload || jumps.Load() != 1 {
			t.Fatalf("echo = %q, jumper CONNECTs = %d", got, jumps.Load())
		}
	})
}
