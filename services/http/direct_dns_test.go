package http

import (
	"crypto/rand"
	"io"
	"net"
	nethttp "net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDirectTCPDNSFallback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rcode   int
		answer6 bool
		partial bool
		bind    bool
		jumper  bool
		wantOK  bool
	}{
		{name: "nxdomain", rcode: dns.RcodeNameError, wantOK: true},
		{name: "servfail", rcode: dns.RcodeServerFailure, wantOK: true},
		{name: "no-address", wantOK: true},
		{name: "ipv4-source-with-only-aaaa", answer6: true, bind: true, wantOK: true},
		{name: "direct-with-parent-jumper", bind: true, jumper: true, wantOK: true},
		{name: "refused-custom-ip", answer6: true},
		{name: "custom-a-silent-aaaa", partial: true, wantOK: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var originRequests, jumperRequests atomic.Int32
			var a, aaaa atomic.Int32
			name := "localhost."
			timeout := 3 * time.Second
			if tc.partial {
				name = "partial-answer.invalid."
				timeout = 500 * time.Millisecond
			}
			origin := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
				originRequests.Add(1)
				_, _ = io.Copy(w, r.Body)
			}))
			t.Cleanup(origin.Close)
			_, port, err := net.SplitHostPort(origin.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			if tc.answer6 && !tc.bind {
				// Confirm the custom AAAA target has no listener on the origin's port.
				guard, err := net.Listen("tcp6", net.JoinHostPort("::1", port))
				if err != nil {
					t.Fatal(err)
				}
				guard.Close()
			}

			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan struct{})
			ns := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }}
			ns.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				reply := new(dns.Msg).SetRcode(q, tc.rcode)
				if len(q.Question) != 1 || q.Question[0].Name != name {
					t.Errorf("unexpected question: %v", q.Question)
				} else {
					switch q.Question[0].Qtype {
					case dns.TypeA:
						a.Add(1)
						if tc.partial {
							reply.Answer = []dns.RR{&dns.A{
								Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1),
							}}
						}
					case dns.TypeAAAA:
						aaaa.Add(1)
						if tc.partial {
							return
						}
						if tc.answer6 {
							reply.Answer = []dns.RR{&dns.AAAA{
								Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.IPv6loopback,
							}}
						}
					}
				}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			})
			done := make(chan error, 1)
			go func() { done <- ns.ActivateAndServe() }()
			select {
			case <-ready:
			case err := <-done:
				pc.Close()
				t.Fatalf("DNS listener: %v", err)
			}
			t.Cleanup(func() {
				if err := ns.Shutdown(); err != nil {
					t.Error(err)
				}
				if err := <-done; err != nil {
					t.Error(err)
				}
			})

			cfg := Config{LocalType: "tcp", LocalAddrs: []string{"127.0.0.1:0"}, BindListen: tc.bind,
				DNSAddresses: []string{pc.LocalAddr().String()}, Timeout: timeout}
			if tc.jumper {
				jump := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
					jumperRequests.Add(1)
					w.WriteHeader(nethttp.StatusBadGateway)
				}))
				t.Cleanup(jump.Close)
				cfg.Jumper = jump.URL
			}
			svc, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(svc.Stop)
			tr := &nethttp.Transport{Proxy: nethttp.ProxyURL(&url.URL{Scheme: "http", Host: svc.listeners[0].Addr().String()})}
			t.Cleanup(tr.CloseIdleConnections)
			client := &nethttp.Client{Transport: tr, Timeout: 5 * time.Second}
			marker := rand.Text()
			resp, err := client.Post("http://"+net.JoinHostPort(name, port)+"/", "text/plain", strings.NewReader(marker))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || a.Load() != 1 || aaaa.Load() != 1 || jumperRequests.Load() != 0 {
				t.Fatalf("A=%d AAAA=%d jumper requests=%d body error=%v", a.Load(), aaaa.Load(), jumperRequests.Load(), err)
			}
			if tc.wantOK {
				if resp.StatusCode != nethttp.StatusOK || string(body) != marker || originRequests.Load() != 1 {
					t.Fatalf("origin requests=%d HTTP %d echo=%q", originRequests.Load(), resp.StatusCode, body)
				}
			} else if resp.StatusCode != nethttp.StatusBadGateway || originRequests.Load() != 0 {
				t.Fatalf("refused address reached origin %d times, HTTP %d", originRequests.Load(), resp.StatusCode)
			}
		})
	}
}
