package dns

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"goproxy/utils"
)

func TestDNSExactProxyEmptyUsesDefaultRoute(t *testing.T) {
	for _, tc := range []struct {
		name, mode, outcome               string
		wildcard, deny, eof, bare, silent bool
		parents, tcp, udp                 uint32
	}{
		{name: "direct", mode: "direct", outcome: "answer", parents: 1, tcp: 1, udp: 1},
		{name: "proxy", mode: "proxy", outcome: "answer", parents: 2, tcp: 2},
		{name: "wildcard", mode: "direct", outcome: "silence", wildcard: true, parents: 1, tcp: 1},
		{name: "denied-direct", mode: "direct", outcome: "silence", deny: true, parents: 1},
		{name: "denied-proxy", mode: "proxy", outcome: "silence", deny: true, parents: 1},
		{name: "exchange-eof", mode: "direct", outcome: "silence", eof: true, parents: 1, tcp: 1},
		{name: "exchange-silent", mode: "direct", outcome: "silence", silent: true, parents: 1, tcp: 1},
		{name: "bare-default", mode: "proxy", outcome: "zero bytes", bare: true, parents: 1, tcp: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const host = "exact.fallback.test."
			deadline := time.Now().Add(8 * time.Second)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			pc, err := net.ListenPacket("udp4", listener.Addr().String())
			if err != nil {
				listener.Close()
				t.Fatal(err)
			}
			var tcpCount, udpCount, parentCount atomic.Uint32
			stopSilent := make(chan struct{})
			defer close(stopSilent)
			handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
				var count uint32
				isTCP := strings.HasPrefix(w.RemoteAddr().Network(), "tcp")
				if isTCP {
					count = tcpCount.Add(1)
				} else {
					udpCount.Add(1)
				}
				if len(req.Question) != 1 || req.Question[0].Name != host {
					t.Error("resolver received an unexpected question")
					return
				}
				if isTCP && tc.eof {
					_ = w.Close()
					return
				}
				if isTCP && tc.silent {
					<-stopSilent
					return
				}
				reply := new(mdns.Msg).SetReply(req)
				if !isTCP || count == 2 {
					reply.Answer = []mdns.RR{&mdns.A{
						Hdr: mdns.RR_Header{Name: host, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 47},
						A:   net.IPv4(192, 0, 2, 8),
					}}
				}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			})
			for _, server := range []*mdns.Server{{Listener: listener, Handler: handler}, {PacketConn: pc, Handler: handler}} {
				ready, done := make(chan struct{}), make(chan error, 1)
				server.NotifyStartedFunc = func() { close(ready) }
				go func() { done <- server.ActivateAndServe() }()
				select {
				case <-ready:
				case err := <-done:
					listener.Close()
					pc.Close()
					t.Fatalf("start resolver: %v", err)
				}
				t.Cleanup(func() {
					if err := server.Shutdown(); err != nil {
						t.Error(err)
					}
					if err := <-done; err != nil {
						t.Error(err)
					}
				})
			}
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				parentCount.Add(1)
				if r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("fixture:allowed")) {
					http.Error(w, "authentication required", http.StatusProxyAuthRequired)
					return
				}
				if r.Method != http.MethodConnect || r.Host != listener.Addr().String() {
					http.Error(w, "unexpected target", http.StatusBadRequest)
					return
				}
				origin, err := (&net.Dialer{Deadline: deadline}).DialContext(r.Context(), "tcp", r.Host)
				if err != nil {
					http.Error(w, "origin unavailable", http.StatusBadGateway)
					return
				}
				defer origin.Close()
				client, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer client.Close()
				if client.SetDeadline(deadline) != nil || origin.SetDeadline(deadline) != nil {
					return
				}
				if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				utils.CopyConn(&utils.ReaderConn{Conn: client, Reader: rw.Reader}, origin)
			}))
			t.Cleanup(parent.Close)
			rule, credentials := host, "fixture:allowed"
			if tc.wildcard {
				rule = "*.fallback.test"
			}
			if tc.deny {
				credentials = "fixture:denied"
			}
			forward := "str://" + rule
			if !tc.bare {
				forward += " proxy"
			}
			svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentProto: "http", ParentType: "tcp",
				ParentAddrs: []string{parent.Listener.Addr().String()}, ParentAuth: credentials,
				QueryServers: []string{listener.Addr().String()}, ForwardFile: forward,
				DefaultMode: tc.mode, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(svc.Stop)
			client, err := net.DialUDP("udp4", nil, svc.listeners[0].LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			query := testDNSQuery(host, mdns.TypeA)
			if _, err := client.Write(query); err != nil {
				t.Fatal(err)
			}
			var request mdns.Msg
			if err := request.Unpack(query); err != nil {
				t.Fatal(err)
			}
			answer := new(mdns.Msg).SetReply(&request)
			answer.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: host, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 47}, A: net.IPv4(192, 0, 2, 8)}}
			outcome := tc.outcome
			if outcome == "zero bytes" && runtime.GOOS == "darwin" {
				outcome = "single NUL"
			}
			checkProxyDNSDatagram(t, client, time.Now().Add(4*time.Second), outcome, answer)
			svc.Stop()
			if parentCount.Load() != tc.parents || tcpCount.Load() != tc.tcp || udpCount.Load() != tc.udp {
				t.Fatalf("DNS routes parent/tcp/udp = %d/%d/%d, want %d/%d/%d", parentCount.Load(), tcpCount.Load(), udpCount.Load(), tc.parents, tc.tcp, tc.udp)
			}
		})
	}
}
