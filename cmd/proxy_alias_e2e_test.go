package cmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/shadowsocks/go-shadowsocks2/socks"
	"golang.org/x/net/http2"

	"goproxy/services/socks5/wire"
	"goproxy/utils"
)

const aliasCLIChild = "GOPROXY_TEST_ALIAS_CLI"

func TestMain(m *testing.M) {
	if os.Getenv(aliasCLIChild) == "1" {
		Execute()
		return
	}
	os.Exit(m.Run())
}

// Use the foreground service's own ready byte. Each invocation gets a fresh
// Cobra flag set and a working directory without implicit routing files.
func startAliasCLI(t *testing.T, args ...string) {
	t.Helper()
	if reason := aliasCLIStartup(t, args...); reason != "" {
		t.Fatalf("%s startup: %s", args[0], reason)
	}
}

// Return the command's diagnostic on an ordinary startup rejection.
func aliasCLIStartup(t *testing.T, args ...string) string {
	t.Helper()
	// t.Context is canceled before cleanup. Only this helper should stop the child.
	ctx, cancel := context.WithCancel(context.WithoutCancel(t.Context()))
	t.Cleanup(cancel)
	child, err := utils.ServiceCommand(ctx, append(args, "--nolog"))
	if err != nil {
		t.Fatal(err)
	}
	sendStop := child.Cancel
	var stopSent atomic.Bool
	child.Cancel = func() error {
		err := sendStop()
		stopSent.Store(err == nil)
		return err
	}
	child.Env = append(child.Env, aliasCLIChild+"=1", utils.AgentReadyEnv+"=1")
	child.Dir = t.TempDir()
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	var stderr bytes.Buffer
	child.Stderr = &stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(10*time.Second, func() { _ = stdout.Close() })
	var ready [1]byte
	_, readErr := io.ReadFull(stdout, ready[:])
	timer.Stop()

	// Wait can close StdoutPipe. Start it only after the readiness read is over.
	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = child.Wait()
		close(exited)
	}()
	if readErr != nil || ready[0] != utils.AgentReadyByte {
		defer func() {
			cancel()
			<-exited
		}()
		if readErr == nil {
			t.Fatalf("%s wrote an invalid readiness byte", args[0])
		}
		if !errors.Is(readErr, io.EOF) {
			t.Fatalf("%s readiness pipe: %v", args[0], readErr)
		}
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s closed its readiness pipe without exiting", args[0])
		}
		var exit *exec.ExitError
		if !errors.As(waitErr, &exit) || exit.ExitCode() != 1 {
			t.Fatalf("%s exited before readiness: %v", args[0], waitErr)
		}
		reason := strings.TrimSpace(stderr.String())
		if reason == "" {
			t.Fatalf("%s exited without a diagnostic", args[0])
		}
		return reason[strings.LastIndexByte(reason, '\n')+1:]
	}
	requireRunning := func() {
		t.Helper()
		select {
		case <-exited:
			t.Fatalf("%s exited after readiness, before the stop request: %v", args[0], waitErr)
		default:
		}
	}
	requireRunning()
	t.Cleanup(func() {
		requireRunning()
		cancel()
		<-exited // ServiceCommand's WaitDelay bounds shutdown.
		// Unix handles SIGTERM and returns success, reported by Wait as context.Canceled.
		// Windows uses Process.Kill, which terminates the child with exit code 1.
		normal := errors.Is(waitErr, context.Canceled)
		if runtime.GOOS == "windows" {
			var exit *exec.ExitError
			normal = errors.As(waitErr, &exit) && exit.ExitCode() == 1
		}
		if !stopSent.Load() || !normal {
			t.Errorf("%s unexpected shutdown: stop delivered=%t, wait=%v", args[0], stopSent.Load(), waitErr)
		}
	})
	return ""
}

func aliasCLIAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func aliasOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin "+r.URL.Path)
	}))
	t.Cleanup(server.Close)
	return server
}

func requireAliasOrigin(t *testing.T, resp *http.Response, path string) {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "origin "+path {
		t.Fatalf("origin response for %s: status %d, body %q, error %v", path, resp.StatusCode, body, err)
	}
}

func TestTunnelParentAliasesCLI(t *testing.T) {
	origin := aliasOrigin(t)
	bridge := aliasCLIAddr(t)
	startAliasCLI(t, "tbridge", "-t", "tcp", "-p", bridge)
	for _, tc := range []struct{ name, server, client string }{
		{"short", "-P", "-P"},
		{"server-long", "--parent", "--bridge"},
		{"client-long", "--bridge", "--parent"},
		{"both-long", "--parent", "--parent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startAliasCLI(t, "tclient", "-T", "tcp", tc.client, bridge, "-k", tc.name)
			exposed := aliasCLIAddr(t)
			startAliasCLI(t, "tserver", "-T", "tcp", tc.server, bridge, "-k", tc.name,
				"-r", exposed+"@"+origin.Listener.Addr().String())
			client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
			resp, err := client.Get("http://" + exposed + "/" + tc.name)
			if err != nil {
				t.Fatal(err)
			}
			requireAliasOrigin(t, resp, "/"+tc.name)
		})
	}
}

func TestProxyAliasHelpCLI(t *testing.T) {
	for _, group := range []struct {
		services, advertised []string
	}{
		{[]string{"tserver", "tclient"}, []string{"-P, --parent", "--bridge"}},
		{[]string{"http"}, []string{"-g, --local-bind-ips", "--gateway"}},
		{[]string{"socks", "sps"}, []string{"-g, --local-bind-ips"}},
	} {
		for _, service := range group.services {
			t.Run(service, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				child, err := utils.ServiceCommand(ctx, []string{service, "--help"})
				if err != nil {
					t.Fatal(err)
				}
				child.Env = append(child.Env, aliasCLIChild+"=1", utils.AgentReadyEnv+"=0")
				out, err := child.CombinedOutput()
				if err != nil {
					t.Fatal(err)
				}
				for _, flag := range group.advertised {
					if !bytes.Contains(out, []byte(flag+" ")) {
						t.Errorf("%s --help: missing %q", service, flag)
					}
				}
			})
		}
	}
}

func TestProxyStartupFlagsCLI(t *testing.T) {
	const jumper = "http://127.0.0.1:2"
	const parentTypeRequired = "parent type unkown,use -T <tls|tcp|ssh|kcp|ws|wss|tcps>"
	const jumperTypes = "jumper only worked of -T with tls | tcp | ws | wss"
	config := filepath.Join(t.TempDir(), "http.args")
	if err := os.WriteFile(config, []byte("-J "+jumper+"\n--parent-type=tcp\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, diagnostic string
		args             []string
	}{
		{"jumper-alone", jumperTypes, []string{"--jumper", jumper}},
		{"jumper-with-parent", parentTypeRequired, []string{"-P", "127.0.0.1:1", "-J", jumper}},
		{"empty-type", jumperTypes, []string{"--parent-type=", "--jumper", jumper}},
		{"h2c-jumper", jumperTypes, []string{"-T", "h2c", "-J", jumper}},
		{"tcp-without-parent", "", []string{"-T", "tcp", "--jumper", jumper}},
		{"configfile", "", []string{"@" + config, "-P", "127.0.0.1:1"}},
		{"ordinary-parent", parentTypeRequired, []string{"-P", "127.0.0.1:1"}},
		{"explicit-parent", "", []string{"-T", "tcp", "-P", "127.0.0.1:1"}},
		{"no-parent", "", nil},
		{"single-empty-parent", "", []string{"--parent="}},
		{"empty-parent-with-jumper", jumperTypes, []string{"--parent=", "-J", jumper}},
	} {
		t.Run("http/"+tc.name, func(t *testing.T) {
			args := append([]string{"http", "-p", "127.0.0.1:0"}, tc.args...)
			if got := aliasCLIStartup(t, args...); got != tc.diagnostic {
				t.Fatalf("startup diagnostic %q, want %q", got, tc.diagnostic)
			}
		})
	}
	for _, service := range []string{"http", "socks", "sps"} {
		t.Run(service+"/dns-interface-without-resolver", func(t *testing.T) {
			if got := aliasCLIStartup(t, service, "-p", "127.0.0.1:0", "--dns-interface", "lo"); got != "--dns-address is required by --dns-interface" {
				t.Fatalf("startup diagnostic %q", got)
			}
		})
	}
}

// A rejection must have a complete HTTP or SOCKS reply. A successful CONNECT
// must deliver the request to the origin and return its path-specific body.
func aliasCONNECT(t *testing.T, protocol, entry, target, path string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", entry, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if protocol == "h2c" {
		cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		var body io.Reader
		if path != "" {
			body = strings.NewReader("GET " + path + " HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "http://"+target, body)
		if err != nil {
			t.Fatal(err)
		}
		response, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.ProtoMajor != 2 {
			t.Fatalf("CONNECT used %s", response.Proto)
		}
		if response.StatusCode == http.StatusOK && path != "" {
			origin, err := http.ReadResponse(bufio.NewReader(response.Body), nil)
			if err != nil {
				t.Fatal(err)
			}
			requireAliasOrigin(t, origin, path)
		}
		return response.StatusCode
	}
	br := bufio.NewReader(conn)
	status := http.StatusOK
	if protocol == "socks" {
		if err := wire.Negotiate(conn, "", ""); err != nil {
			t.Fatal(err)
		}
		if err := utils.WriteFull(conn, append([]byte{5, 1, 0}, socks.ParseAddr(target)...)); err != nil {
			t.Fatal(err)
		}
		var header [3]byte
		if _, err := io.ReadFull(br, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
			t.Fatalf("SOCKS reply header %x, error %v", header, err)
		}
		if _, err := socks.ReadAddr(br); err != nil {
			t.Fatal(err)
		}
		status = int(header[1])
		if status != 0 {
			return status
		}
	} else {
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		status = resp.StatusCode
		if status != http.StatusOK {
			resp.Body.Close()
			return status
		}
	}
	if path == "" {
		return status
	}
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n", path); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireAliasOrigin(t, resp, path)
	return status
}

// Only gateway.test has local answers. Other names are known only to the parent.
func aliasResolver(t *testing.T, ipv4, ipv6 net.IP) (string, func() [2]int32) {
	t.Helper()
	var a, aaaa atomic.Int32
	addr := startAliasDNS(t, func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg).SetReply(req)
		if len(req.Question) != 1 {
			reply.Rcode = dns.RcodeFormatError
			_ = w.WriteMsg(reply)
			return
		}
		q := req.Question[0]
		h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}
		switch {
		case strings.EqualFold(q.Name, "other-port.test."):
			t.Errorf("local resolver received %s for a non-listening port", q.Name)
			reply.Rcode = dns.RcodeNameError
		case !strings.EqualFold(q.Name, "gateway.test."):
			reply.Rcode = dns.RcodeNameError
		case q.Qtype == dns.TypeA:
			a.Add(1)
			reply.Answer = []dns.RR{&dns.A{Hdr: h, A: ipv4}}
		case q.Qtype == dns.TypeAAAA:
			aaaa.Add(1)
			if ipv6 != nil {
				reply.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: ipv6}}
			}
		}
		_ = w.WriteMsg(reply)
	})
	return addr, func() [2]int32 { return [2]int32{a.Load(), aaaa.Load()} }
}

func startAliasDNS(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		pc.Close()
		t.Fatalf("start DNS: %v", err)
	}
	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return pc.LocalAddr().String()
}

func TestProxyDNSFallbackCLI(t *testing.T) {
	origin := aliasOrigin(t)
	_, port, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ service, protocol, carrier string }{
		{"http", "http", "tcp"}, {"http", "h2c", "h2c"}, {"socks", "socks", "tcp"},
		{"sps", "http", "tcp"}, {"sps", "socks", "tcp"}, {"sps", "h2c", "h2c"},
	} {
		t.Run(tc.service+"/"+tc.protocol, func(t *testing.T) {
			var customA, customAAAA, silentA, silentAAAA atomic.Int32
			resolver := startAliasDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
				if len(q.Question) != 1 {
					t.Error("expected a single DNS question")
					return
				}
				question := q.Question[0]
				reply := new(dns.Msg).SetReply(q)
				switch strings.ToLower(question.Name) {
				case "localhost.":
					switch question.Qtype {
					case dns.TypeA:
						silentA.Add(1)
					case dns.TypeAAAA:
						silentAAAA.Add(1)
					}
					return // Both queries must time out before the system dial.
				case "custom-origin.test.":
					switch question.Qtype {
					case dns.TypeA:
						customA.Add(1)
						reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1)}}
					case dns.TypeAAAA:
						customAAAA.Add(1)
					}
				default:
					t.Errorf("unexpected name %s", question.Name)
					reply.Rcode = dns.RcodeNameError
				}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			})
			ok, denied := http.StatusOK, http.StatusBadGateway
			if tc.protocol == "socks" {
				ok, denied = 0, int(socks.ErrHostUnreachable)
			}
			startWithOrigin := func(t *testing.T, extra ...string) string {
				t.Helper()
				entry := aliasCLIAddr(t)
				args := []string{tc.service, "-p", entry, "-t", tc.carrier, "--timeout", "500",
					"--bind-listen", "--dns-address", resolver}
				startAliasCLI(t, append(args, extra...)...)
				beforeA, beforeAAAA := customA.Load(), customAAAA.Load()
				code := aliasCONNECT(t, tc.protocol, entry, "custom-origin.test:"+port, "/custom")
				if a, aaaa := customA.Load()-beforeA, customAAAA.Load()-beforeAAAA; code != ok || a != 1 || aaaa != 1 {
					t.Fatalf("custom DNS reply: CONNECT %d, A=%d AAAA=%d", code, a, aaaa)
				}
				return entry
			}
			t.Run("timeout", func(t *testing.T) {
				entry := startWithOrigin(t)
				if code := aliasCONNECT(t, tc.protocol, entry, "localhost.:"+port, "/fallback"); code != ok || silentA.Load() != 1 || silentAAAA.Load() != 1 {
					t.Fatalf("system fallback: CONNECT %d, A=%d AAAA=%d", code, silentA.Load(), silentAAAA.Load())
				}
				_, listenPort, _ := net.SplitHostPort(entry)
				if code := aliasCONNECT(t, tc.protocol, entry, "localhost.:"+listenPort, ""); code != denied || silentA.Load() < 2 || silentAAAA.Load() < 2 {
					t.Fatalf("fallback to listener: CONNECT %d, A=%d AAAA=%d", code, silentA.Load(), silentAAAA.Load())
				}
			})
			t.Run("missing-interface", func(t *testing.T) {
				if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
					t.Skip("missing-interface routing is specified for Linux and Darwin")
				}
				const missing = "gpx-missing0"
				if _, err := net.InterfaceByName(missing); err == nil {
					t.Fatalf("test requires %s to be absent", missing)
				}
				startWithOrigin(t, "--dns-interface", missing)
			})
		})
	}
}

func TestIntelligentProbeRouteCLI(t *testing.T) {
	for _, service := range []string{"http", "socks"} {
		t.Run(service, func(t *testing.T) {
			const hostname = "probe-route.test"
			probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = probe.Close() })
			_, probePort, _ := net.SplitHostPort(probe.Addr().String())
			var queriesA, queriesAAAA, parentHits, jumperHits atomic.Int32
			var dnsAllowed atomic.Bool
			dnsAllowed.Store(true)
			resolver := startAliasDNS(t, func(w dns.ResponseWriter, q *dns.Msg) {
				reply := new(dns.Msg).SetReply(q)
				if len(q.Question) != 1 || !strings.EqualFold(q.Question[0].Name, hostname+".") {
					t.Errorf("unexpected DNS question %v", q.Question)
					reply.Rcode = dns.RcodeNameError
				} else {
					switch q.Question[0].Qtype {
					case dns.TypeA:
						queriesA.Add(1)
						if dnsAllowed.Load() {
							reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1)}}
						}
					case dns.TypeAAAA:
						queriesAAAA.Add(1)
					}
				}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			})
			parentOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				parentHits.Add(1)
				dnsAllowed.Store(false)
				fmt.Fprint(w, "origin "+r.URL.Path)
			}))
			t.Cleanup(parentOrigin.Close)
			parent := aliasCLIAddr(t)
			startAliasCLI(t, "sps", "-p", parent, "--rewrite", "str://*="+parentOrigin.Listener.Addr().String())
			jumperAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if target := r.URL.Query().Get("target"); target != parent {
					t.Errorf("jumper received CONNECT for %q, want only %q", target, parent)
					w.WriteHeader(http.StatusForbidden)
					return
				}
				jumperHits.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(jumperAuth.Close)
			jumper := aliasCLIAddr(t)
			startAliasCLI(t, "http", "-p", jumper, "--auth-url", jumperAuth.URL, "--auth-nouser")
			entry := aliasCLIAddr(t)
			startAliasCLI(t, service, "-p", entry, "-T", "tcp", "-P", parent, "--jumper", "http://"+jumper,
				"--intelligent", "intelligent", "--interval", "200ms", "--dns-address", resolver, "--dns-ttl", "0")
			ok := http.StatusOK
			if service == "socks" {
				ok = 0
			}
			if code := aliasCONNECT(t, service, entry, net.JoinHostPort(hostname, probePort), "/upstream"); code != ok || parentHits.Load() != 1 || jumperHits.Load() == 0 {
				t.Fatalf("first CONNECT %d, parent requests %d, jumper requests %d", code, parentHits.Load(), jumperHits.Load())
			}
			deadline := time.Now().Add(4 * time.Second)
			_ = probe.SetDeadline(deadline)
			c, err := probe.Accept()
			if err != nil {
				t.Fatalf("registered probe address: %v", err)
			}
			defer c.Close()
			_ = c.SetReadDeadline(deadline)
			var first [1]byte
			if n, err := c.Read(first[:]); n != 0 || err != io.EOF || queriesA.Load() != 1 || queriesAAAA.Load() != 1 {
				t.Fatalf("probe read %d bytes, error %v, A=%d AAAA=%d", n, err, queriesA.Load(), queriesAAAA.Load())
			}
			dnsAllowed.Store(true)
			direct := aliasOrigin(t)
			_, nextPort, _ := net.SplitHostPort(direct.Listener.Addr().String())
			if code := aliasCONNECT(t, service, entry, net.JoinHostPort(hostname, nextPort), "/direct"); code != ok || parentHits.Load() != 1 {
				t.Fatalf("second CONNECT %d, parent requests %d", code, parentHits.Load())
			}
		})
	}
}

func TestProxyLocalBindIPsCLI(t *testing.T) {
	const public4, public6 = "127.0.0.23", "2001:db8::23"
	dnsAddr, gatewayQuestions := aliasResolver(t, net.IPv4(192, 0, 2, 99), net.ParseIP(public6))
	origin := aliasOrigin(t)
	var parentRequests atomic.Int32
	parentAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		parentRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(parentAuth.Close)
	parent := aliasCLIAddr(t)
	// One real SPS parent accepts both protocols. Its wildcard rewrite
	// keeps every requested authority inside the fixture, including on replay.
	startAliasCLI(t, "sps", "-p", parent, "--auth-url", parentAuth.URL, "--auth-nouser",
		"--rewrite", "str://*="+origin.Listener.Addr().String(), "--max-conns-rate", "0")
	for _, tc := range []struct{ name, service, secondFlag string }{
		{"http-repeated-short", "http", "-g"},
		{"http", "http", "--local-bind-ips"},
		{"socks", "socks", "--local-bind-ips"},
		{"sps", "sps", "--local-bind-ips"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previousQuestions := gatewayQuestions()
			entry := aliasCLIAddr(t)
			args := []string{tc.service, "-p", entry, "-P", parent, "-T", "tcp", "--max-conns-rate", "0",
				"-g", public4, tc.secondFlag, "[" + public6 + "]", "--dns-address", dnsAddr}
			protocols := []string{tc.service}
			if tc.service == "sps" {
				protocols = []string{"http", "socks"}
			} else {
				args = append(args, "--always")
			}
			startAliasCLI(t, args...)
			_, port, _ := net.SplitHostPort(entry)
			_, otherPort, _ := net.SplitHostPort(origin.Listener.Addr().String())
			for _, protocol := range protocols {
				allowed, denied := http.StatusOK, http.StatusBadGateway
				if protocol == "socks" {
					allowed, denied = 0, int(socks.ErrHostUnreachable)
				}
				for _, request := range []struct {
					name, host, port string
					reject           bool
				}{
					{"unlisted-same-port", "192.0.2.99", port, false},
					{"first", public4, port, true},
					{"second", "2001:db8:0:0:0:0:0:23", port, true},
					{"custom-dns", "gateway.test", port, true},
					{"socket-address", "127.0.0.1", port, true},
					{"parent-only-domain", "parent-only.test", port, false},
					{"listed-other-port", public4, otherPort, false},
					{"domain-other-port", "other-port.test", otherPort, false},
				} {
					t.Run(protocol+"/"+request.name, func(t *testing.T) {
						before := parentRequests.Load()
						code := aliasCONNECT(t, protocol, entry, net.JoinHostPort(request.host, request.port), "/"+t.Name())
						if request.name == "custom-dns" && gatewayQuestions() == previousQuestions {
							t.Error("configured DNS server never received the gateway question")
						}
						want, calls := allowed, int32(1)
						if request.reject {
							want, calls = denied, 0
						}
						if got := parentRequests.Load() - before; code != want || got != calls {
							t.Errorf("reply %d, parent requests %d; want %d, %d", code, got, want, calls)
						}
					})
				}
			}
		})
	}
	t.Run("legacy-http-gateway", func(t *testing.T) {
		const gateway = "gateway.test"
		resolver, questions := aliasResolver(t, net.IPv4(127, 0, 0, 1), nil)
		// Keep one port reserved while selecting the other so they are distinct.
		reserved, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer reserved.Close()
		second := reserved.Addr().String()
		entry := aliasCLIAddr(t)
		if err := reserved.Close(); err != nil {
			t.Fatal(err)
		}
		startAliasCLI(t, "http", "-p", entry+","+second, "-P", parent, "-T", "tcp", "--always",
			"--gateway", gateway+"; [::1], 127.0.0.1", "-g", public4, "--dns-address", resolver, "--dns-ttl", "0")
		before := parentRequests.Load()
		got := aliasCONNECT(t, "http", entry, origin.Listener.Addr().String(), "/legacy-direct")
		if got != http.StatusOK || parentRequests.Load() != before {
			t.Fatalf("legacy gateway bypass: status %d, parent requests %d", got, parentRequests.Load()-before)
		}
		_, originPort, _ := net.SplitHostPort(origin.Listener.Addr().String())
		beforeDNS := questions()
		got = aliasCONNECT(t, "http", second, net.JoinHostPort(gateway, originPort), "/legacy-domain")
		if after := questions(); got != http.StatusOK || after[0] == beforeDNS[0] || parentRequests.Load() != before {
			t.Fatalf("gateway domain bypass: status %d, A questions %d, parent requests %d", got, after[0]-beforeDNS[0], parentRequests.Load()-before)
		}
		_, port, _ := net.SplitHostPort(entry)
		_, secondPort, _ := net.SplitHostPort(second)
		for _, tc := range []struct{ name, host, port string }{
			{"same-listener", gateway, port},
			{"other-listener", gateway, secondPort},
			{"additional-ip", public4, port},
		} {
			t.Run(tc.name, func(t *testing.T) {
				beforeDNS, beforeParent := questions(), parentRequests.Load()
				code := aliasCONNECT(t, "http", entry, net.JoinHostPort(tc.host, tc.port), "")
				if after, p := questions(), parentRequests.Load()-beforeParent; code != http.StatusBadGateway || after != beforeDNS || p != 0 {
					t.Errorf("gateway loop: status %d, A=%d AAAA=%d, parent requests %d", code, after[0]-beforeDNS[0], after[1]-beforeDNS[1], p)
				}
			})
		}
	})
}
