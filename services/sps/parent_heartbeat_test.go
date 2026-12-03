package sps

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	httpservice "goproxy/services/http"
	"goproxy/services/socks5"
	"goproxy/utils"

	"github.com/miekg/dns"
)

const parentHeartbeatWait = 5 * time.Second

func TestOrdinaryParentHeartbeatRoute(t *testing.T) {
	for _, tc := range []struct {
		name, service string
		jumper, bound bool
	}{
		{"http", "http", false, false},
		{"http-jumper", "http", true, false},
		{"sps-jumper", "sps", true, false},
		{"socks", "socks", false, false},
		{"socks-bound", "socks", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names := []string{"one.parent.invalid", "two.parent.invalid"}
			if tc.service == "http" {
				names = []string{"localhost", "localhost"}
			}
			var answered [2]atomic.Bool
			var queries atomic.Int32
			var business atomic.Bool
			ns := parentHeartbeatDNS(t, func(q dns.Question, reply *dns.Msg) bool {
				if queries.Add(1) == 1 && tc.service == "http" && !business.Load() {
					t.Errorf("configured DNS received %s %s before any HTTP client request", dns.Type(q.Qtype), q.Name)
				}
				i := slices.Index(names, strings.TrimSuffix(q.Name, "."))
				switch {
				case i < 0:
					reply.Rcode = dns.RcodeNameError
				case tc.service == "http" && !business.Load():
					reply.Rcode = dns.RcodeServerFailure
				case q.Qtype == dns.TypeA && q.Qclass == dns.ClassINET:
					answered[i].Store(true)
					reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
				}
				return true
			})
			cfg := Config{DNSAddresses: []string{ns}, LBTimeout: time.Second, LBRetryTime: time.Hour}
			var parents []string
			var listeners []*net.TCPListener
			for _, name := range names {
				ln, addr := parentHeartbeatListener(t, name)
				parents = append(parents, addr)
				listeners = append(listeners, ln)
			}
			cfg.ParentAddrs = parents

			var jumpCalls atomic.Int32
			if tc.jumper {
				var jumpDNS []string
				if tc.service == "sps" {
					jumpDNS = cfg.DNSAddresses
				}
				cfg.Jumper = parentHeartbeatJumper(t, parents, jumpDNS, func(string) { jumpCalls.Add(1) })
			}
			if tc.bound {
				// This business source cannot connect to either IPv4-only parent.
				cfg.BindIPs = []string{"[::1]:*"}
			}
			entry, _ := startParentHeartbeatEntry(t, tc.service, cfg)
			for i, ln := range listeners {
				readParentHeartbeat(t, ln, parents[i])
				if tc.service != "http" && !answered[i].Load() {
					t.Fatalf("no custom DNS A answer for %s", names[i])
				}
			}
			if n := jumpCalls.Load(); n != 0 {
				t.Fatalf("the jumper received %d CONNECTs before any client request", n)
			}
			if tc.bound {
				return
			}

			// The same entry and parent ports now carry an application request.
			business.Store(true)
			_, backend := startSPSTestService(t, Config{})
			var forwarded atomic.Int32
			var workers sync.WaitGroup
			t.Cleanup(func() {
				for _, ln := range listeners {
					_ = ln.Close()
				}
				workers.Wait()
			})
			for _, ln := range listeners {
				if err := ln.SetDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
				workers.Go(func() {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					out, err := (&net.Dialer{Timeout: parentHeartbeatWait}).DialContext(t.Context(), "tcp", backend)
					if err != nil {
						t.Errorf("parent fixture: %v", err)
						return
					}
					forwarded.Add(1)
					utils.RelayContext(t.Context(), c, out, 0, nil, nil, nil)
				})
			}
			const payload = "origin received the request"
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/through-parent" {
					http.NotFound(w, r)
					return
				}
				_, _ = io.WriteString(w, payload)
			}))
			t.Cleanup(origin.Close)
			scheme := "http"
			if tc.service == "socks" {
				scheme = "socks5"
			}
			tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: entry}), DisableKeepAlives: true}
			t.Cleanup(tr.CloseIdleConnections)
			client := http.Client{Transport: tr, Timeout: parentHeartbeatWait}
			resp, err := client.Get(origin.URL + "/through-parent")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(payload)+1)))
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != payload || forwarded.Load() != 1 {
				t.Fatalf("proxied GET: status=%d body=%q read=%v parent connections=%d", resp.StatusCode, body, err, forwarded.Load())
			}
			if tc.jumper && jumpCalls.Load() != 1 {
				t.Fatalf("the business request used the jumper %d times", jumpCalls.Load())
			}
			if tc.service == "http" && !tc.jumper && !answered[0].Load() {
				t.Fatal("the HTTP business connection did not use the configured parent DNS")
			}
		})
	}
}

func TestOrdinaryParentHeartbeatDNSFailure(t *testing.T) {
	for _, service := range []string{"socks", "sps"} {
		failures := []string{"servfail", "nodata", "timeout"}
		if service == "sps" {
			failures = append(failures, "servfail-jumper")
		}
		for _, failure := range failures {
			t.Run(service+"/"+failure, func(t *testing.T) {
				rejected, target := parentHeartbeatListener(t, "localhost")
				control, numeric := parentHeartbeatListener(t, "127.0.0.1")
				rounds := make(chan time.Time, 2)
				ns := parentHeartbeatDNS(t, func(q dns.Question, reply *dns.Msg) bool {
					if q.Name != "localhost." {
						reply.Rcode = dns.RcodeNameError
						return true
					}
					// A and AAAA are concurrent. A second A for this sole named
					// parent can only begin after the first probe has finished.
					if q.Qtype == dns.TypeA {
						select {
						case rounds <- time.Now():
						default:
						}
					}
					if failure == "servfail" || failure == "servfail-jumper" {
						reply.Rcode = dns.RcodeServerFailure
					}
					return failure != "timeout"
				})
				cfg := Config{
					ParentAddrs: []string{target, numeric}, DNSAddresses: []string{ns},
					LBTimeout: 300 * time.Millisecond, LBRetryTime: 100 * time.Millisecond,
				}
				var bypass <-chan struct{}
				if failure == "servfail-jumper" {
					hit := make(chan struct{})
					mark := sync.OnceFunc(func() { close(hit) })
					cfg.Jumper = parentHeartbeatJumper(t, cfg.ParentAddrs, nil, func(addr string) {
						if addr == target {
							mark()
						}
					})
					bypass = hit
				}
				_, stop := startParentHeartbeatEntry(t, service, cfg)
				readParentHeartbeat(t, control, numeric)
				var starts [2]time.Time
				deadline := time.After(parentHeartbeatWait)
				for i := range starts {
					select {
					case starts[i] = <-rounds:
					case <-bypass:
						t.Fatalf("jumper received CONNECT for %s despite custom DNS refusal", target)
					case <-deadline:
						t.Fatalf("named parent did not finish a probe and retry: A queries=%d", i)
					}
				}
				stop()
				select {
				case <-bypass:
					t.Fatalf("jumper received CONNECT for %s despite custom DNS refusal", target)
				default:
				}
				if elapsed := starts[1].Sub(starts[0]); failure == "timeout" && elapsed >= 2*time.Second {
					t.Fatalf("retry after %v, want the 300ms probe timeout before the 3s DNS wire timeout", elapsed)
				}

				// A system dial to the same name must work. Its marker must be
				// first in the accept queue after all probe workers have stopped.
				marker, err := net.DialTimeout("tcp", target, parentHeartbeatWait)
				if err != nil {
					t.Fatalf("system positive control for %s: %v", target, err)
				}
				defer marker.Close()
				markerDeadline := time.Now().Add(parentHeartbeatWait)
				if err := marker.SetWriteDeadline(markerDeadline); err != nil {
					t.Fatal(err)
				}
				if _, err := marker.Write([]byte{'M'}); err != nil {
					t.Fatal(err)
				}
				if err := rejected.SetDeadline(markerDeadline); err != nil {
					t.Fatal(err)
				}
				first, err := rejected.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer first.Close()
				if err := first.SetReadDeadline(markerDeadline); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if _, err := io.ReadFull(first, b[:]); err != nil || b[0] != 'M' || first.RemoteAddr().String() != marker.LocalAddr().String() {
					t.Fatalf("unexpected connection to %s after DNS %s: read=%v byte=%x peer=%s, want marker from %s",
						target, failure, err, b[0], first.RemoteAddr(), marker.LocalAddr())
				}
			})
		}
	}
}

func TestOrdinaryParentHeartbeatMixedQUIC(t *testing.T) {
	plain, addr := parentHeartbeatListener(t, "localhost")
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	_, port, err := net.SplitHostPort(packet.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	const name = "quic.parent.invalid"
	var ordinaryQueries atomic.Int32
	var quicAnswer atomic.Bool
	ns := parentHeartbeatDNS(t, func(q dns.Question, reply *dns.Msg) bool {
		switch q.Name {
		case "localhost.":
			ordinaryQueries.Add(1)
			reply.Rcode = dns.RcodeServerFailure
		case name + ".":
			if q.Qtype == dns.TypeA && q.Qclass == dns.ClassINET {
				quicAnswer.Store(true)
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass}, A: net.IPv4(127, 0, 0, 1)}}
			}
		default:
			reply.Rcode = dns.RcodeNameError
		}
		return true
	})
	endpoint := "http://" + net.JoinHostPort(name, port) + "?parent-type=quic&parent-tls-single=true"
	startParentHeartbeatEntry(t, "http", Config{
		ParentAddrs: []string{addr, endpoint}, DNSAddresses: []string{ns},
		LBTimeout: time.Second, LBRetryTime: time.Hour,
	})
	if err := packet.SetReadDeadline(time.Now().Add(parentHeartbeatWait)); err != nil {
		t.Fatal(err)
	}
	var buf [2048]byte
	n, _, err := packet.ReadFrom(buf[:])
	if err != nil || n < 1200 || buf[0]&0xc0 != 0xc0 || !quicAnswer.Load() {
		t.Fatalf("QUIC parent: datagram bytes=%d header=%02x read=%v custom DNS answered=%t", n, buf[0], err, quicAnswer.Load())
	}
	readParentHeartbeat(t, plain, addr)
	if n := ordinaryQueries.Load(); n != 0 {
		t.Fatalf("ordinary parent sent %d queries to custom DNS in the mixed group", n)
	}
}

func startParentHeartbeatEntry(t *testing.T, service string, cfg Config) (string, func()) {
	t.Helper()
	entry := freeTCPAddr(t)
	cfg.LocalAddrs, cfg.LocalType = []string{entry}, "tcp"
	cfg.ParentType, cfg.ParentProto, cfg.Timeout = "tcp", "http", parentHeartbeatWait
	var svc interface {
		Start(context.Context) error
		Stop()
	}
	var err error
	switch service {
	case "http":
		svc, err = httpservice.New(httpservice.Config{
			LocalAddrs: cfg.LocalAddrs, LocalType: cfg.LocalType, Always: true, Timeout: cfg.Timeout,
			ParentAddrs: cfg.ParentAddrs, ParentType: cfg.ParentType, DNSAddresses: cfg.DNSAddresses,
			Jumper: cfg.Jumper, BindIPs: cfg.BindIPs, LBRetryTime: cfg.LBRetryTime, LBTimeout: cfg.LBTimeout,
		})
	case "socks":
		svc, err = socks5.New(socks5.Config{
			LocalAddrs: cfg.LocalAddrs, LocalType: cfg.LocalType, Always: true, Timeout: cfg.Timeout,
			ParentAddrs: cfg.ParentAddrs, ParentType: cfg.ParentType, DNSAddresses: cfg.DNSAddresses,
			Jumper: cfg.Jumper, BindIPs: cfg.BindIPs, LBRetryTime: cfg.LBRetryTime, LBTimeout: cfg.LBTimeout,
		})
	case "sps":
		svc, err = New(cfg)
	default:
		t.Fatalf("unknown service %q", service)
	}
	if err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(svc.Stop)
	t.Cleanup(stop)
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return entry, stop
}

func parentHeartbeatListener(t *testing.T, name string) (*net.TCPListener, string) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return ln, net.JoinHostPort(name, port)
}

func readParentHeartbeat(t *testing.T, ln *net.TCPListener, parent string) {
	t.Helper()
	deadline := time.Now().Add(parentHeartbeatWait)
	if err := ln.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("%s received no TCP heartbeat: %v", parent, err)
	}
	defer c.Close()
	if err := c.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var first [1]byte
	if n, err := c.Read(first[:]); n != 0 || err != io.EOF {
		t.Fatalf("%s heartbeat: bytes=%d read=%v, want empty EOF", parent, n, err)
	}
}

func parentHeartbeatJumper(t *testing.T, parents, servers []string, observe func(string)) string {
	t.Helper()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		observe(target)
		if !slices.Contains(parents, target) {
			http.Error(w, "unexpected jumper target", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(api.Close)
	_, jump := startSPSTestService(t, Config{AuthURL: api.URL, AuthNoUser: true, DNSAddresses: servers})
	return "http://" + jump
}

func parentHeartbeatDNS(t *testing.T, answer func(dns.Question, *dns.Msg) bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	ns := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }}
	ns.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg).SetReply(req)
		if len(req.Question) != 1 {
			reply.Rcode = dns.RcodeFormatError
		} else if !answer(req.Question[0], reply) {
			return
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
		_ = pc.Close()
		t.Fatalf("DNS fixture startup: %v", err)
	}
	t.Cleanup(func() {
		if err := ns.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return pc.LocalAddr().String()
}
