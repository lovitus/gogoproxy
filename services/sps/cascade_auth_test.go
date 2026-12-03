package sps

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/socks"
)

func TestSPSCascadeAuthentication(t *testing.T) {
	const client = "guest:client-pass"
	const global = "configured:global:pass"
	const endpoint = "endpoint:p@ss:word"
	for _, tc := range []struct {
		name, client, local, endpoint, global, want string
		dynamic                                     bool
	}{
		{name: "client only", client: client, want: client},
		{name: "all anonymous"},
		{name: "parent only", global: global, want: global},
		{name: "explicit beats client", client: client, global: global, want: global},
		{name: "endpoint beats global", client: client, endpoint: endpoint, global: global, want: endpoint},
		{name: "local consumes client", client: client, local: "required"},
		{name: "local and parent", client: client, local: "required", global: global, want: global},
		{name: "optional auth still local", client: client, local: "optional"},
		{name: "optional anonymous local and parent", local: "optional", global: global, want: global},
		{name: "IP limit with configured parent", client: client, local: "ip", want: client},
		{name: "IP selected parent gets no client secret", client: client, local: "ip", dynamic: true},
		{name: "API endpoint beats global", client: client, local: "optional", dynamic: true, endpoint: endpoint, global: global, want: endpoint},
		{name: "API endpoint without credentials", client: client, local: "optional", dynamic: true},
		{name: "explicit global for dynamic endpoint", client: client, local: "optional", dynamic: true, global: global, want: global},
	} {
		for _, flow := range []string{"basic-to-socks", "basic-to-http", "socks-to-basic", "basic-connect-to-http", "socks-udp"} {
			t.Run(tc.name+"/"+flow, func(t *testing.T) {
				proto := "socks"
				if flow == "basic-to-http" || flow == "socks-to-basic" || flow == "basic-connect-to-http" {
					proto = "http"
				}
				wantUser, wantPass, _ := strings.Cut(tc.want, ":")
				var parentCalls atomic.Int32
				parentAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					q := r.URL.Query()
					if q.Get("user") != wantUser || q.Get("pass") != wantPass || q.Get("service") != proto {
						t.Error("parent received unexpected credentials or protocol")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					if flow == "basic-to-http" && (!strings.HasPrefix(q.Get("target"), "http://") || !strings.HasSuffix(q.Get("target"), "/check")) {
						t.Error("parent authenticated a tunnel instead of the HTTP request")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					parentCalls.Add(1)
					w.WriteHeader(http.StatusNoContent)
				}))
				t.Cleanup(parentAPI.Close)
				_, parent := startSPSTestService(t, Config{
					AuthURL: parentAPI.URL, AuthNoUser: tc.want == "", UDPEnabled: true,
				})
				ep := &url.URL{Scheme: proto, Host: parent}
				if tc.endpoint != "" {
					u, p, _ := strings.Cut(tc.endpoint, ":")
					ep.User = url.UserPassword(u, p)
				}
				cfg := Config{ParentAddrs: []string{ep.String()}, ParentAuth: tc.global, UDPEnabled: true, LBRetryTime: time.Hour}
				if tc.dynamic {
					// A static parent exists but this route must use the policy.
					// Leave the unused listener open without serving any requests.
					unused, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = unused.Close() })
					cfg.ParentAddrs = []string{proto + "://" + unused.Addr().String()}
				}
				switch tc.local {
				case "required":
					cfg.AuthPairs = []string{client}
				case "optional":
					localAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						u, p, _ := strings.Cut(tc.client, ":")
						if r.URL.Query().Get("user") != u || r.URL.Query().Get("pass") != p {
							t.Error("optional local authentication lost client credentials")
							w.WriteHeader(http.StatusForbidden)
							return
						}
						if tc.dynamic {
							w.Header().Set("upstream", ep.String())
							w.Header().Set("outgoing", "::1")
						}
						w.WriteHeader(http.StatusNoContent)
					}))
					t.Cleanup(localAPI.Close)
					cfg.AuthURL, cfg.AuthNoUser = localAPI.URL, true
				case "ip":
					upstream := ""
					if tc.dynamic {
						upstream = ep.String()
					}
					cfg.IPLimitFile = filepath.Join(t.TempDir(), "ip.limit")
					if err := os.WriteFile(cfg.IPLimitFile, []byte("127.0.0.1:8:0:"+upstream+"\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				_, addr := startSPSTestService(t, cfg)
				control := cascadeDial(t, addr)
				if flow == "socks-udp" {
					cascadeGreet(t, control, tc.client)
					packet, relay := cascadeUDPAssociate(t, control)
					cascadeUDPExchange(t, packet, relay, startTestUDPEcho(t), "origin-datagram")
				} else {
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if len(r.Header.Values("Proxy-Authorization")) != 0 || r.Header.Get("Authorization") != "Bearer for-origin" || r.RequestURI != "/check" {
							t.Error("origin received incorrect HTTP fields or path")
						}
						_, _ = io.WriteString(w, "origin-response")
					}))
					t.Cleanup(origin.Close)
					target := origin.Listener.Addr().String()
					path := origin.URL + "/check"
					proxyField := ""
					input := bufio.NewReader(control)
					if flow == "socks-to-basic" {
						cascadeGreet(t, control, tc.client)
						cascadeCommand(t, control, 1, target)
						path = "/check"
					} else if tc.client != "" {
						proxyField = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(tc.client)) + "\r\n"
					}
					if flow == "basic-connect-to-http" {
						if _, err := fmt.Fprintf(control, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, proxyField); err != nil {
							t.Fatal(err)
						}
						resp, err := http.ReadResponse(input, &http.Request{Method: http.MethodConnect})
						if err != nil {
							t.Fatal(err)
						}
						if resp.StatusCode != 200 {
							t.Fatalf("CONNECT status = %d", resp.StatusCode)
						}
						// The next bytes on this connection belong to the tunnel.
						path, proxyField = "/check", ""
					}
					if _, err := fmt.Fprintf(control, "GET %s HTTP/1.1\r\nHost: %s\r\n%sAuthorization: Bearer for-origin\r\nConnection: close\r\n\r\n", path, target, proxyField); err != nil {
						t.Fatal(err)
					}
					resp, err := http.ReadResponse(input, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer resp.Body.Close()
					got, err := io.ReadAll(resp.Body)
					if err != nil || resp.StatusCode != 200 || string(got) != "origin-response" {
						t.Fatalf("origin response = %d %q, err = %v", resp.StatusCode, got, err)
					}
				}
				wantCalls := int32(1)
				if flow == "socks-udp" {
					wantCalls = 2 // Parent authenticates both greeting and UDP ASSOCIATE.
				}
				if got := parentCalls.Load(); got != wantCalls {
					t.Fatalf("parent authenticated %d times, want %d", got, wantCalls)
				}
			})
		}
	}
}

func cascadeDial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func cascadeGreet(t *testing.T, conn net.Conn, credentials string, offered ...byte) {
	t.Helper()
	method := byte(0)
	if credentials != "" {
		method = 2
	}
	if len(offered) == 0 {
		offered = []byte{method}
	}
	if _, err := conn.Write(append([]byte{5, byte(len(offered))}, offered...)); err != nil {
		t.Fatal(err)
	}
	if got := spsReadExactly(t, conn, 2); !bytes.Equal(got, []byte{5, method}) {
		t.Fatalf("SOCKS method selection = %x, want %d", got, method)
	}
	if method == 2 {
		user, pass, _ := strings.Cut(credentials, ":")
		request := append([]byte{1, byte(len(user))}, user...)
		request = append(request, byte(len(pass)))
		if _, err := conn.Write(append(request, pass...)); err != nil {
			t.Fatal(err)
		}
		if got := spsReadExactly(t, conn, 2); !bytes.Equal(got, []byte{1, 0}) {
			t.Fatalf("RFC1929 result = %x", got)
		}
	}
}

func TestSPSCascadeDualMethodConnect(t *testing.T) {
	const client = "tenant:client-pass"
	const global = "pool:parent-pass"
	type parent struct{ prefix, credentials string }
	fixed := parent{"http://peer:fixed@", "peer:fixed"}
	bare := parent{"", global}
	cascade := parent{"socks5://", client}
	for _, tc := range []struct {
		name, global, login string
		parents             []parent
		local, optional     bool
	}{
		{name: "URL credential", parents: []parent{fixed}},
		{name: "global credential", global: global, parents: []parent{bare}},
		{name: "URL and global cover pool", global: global, parents: []parent{fixed, bare}},
		{name: "client credential needed", login: client, parents: []parent{cascade}},
		{name: "only second parent needs client", login: client, parents: []parent{fixed, cascade}},
		{name: "required local login", local: true, login: client, parents: []parent{fixed}},
		{name: "optional local login", local: true, optional: true, login: client, parents: []parent{fixed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{ParentProto: "socks", ParentAuth: tc.global, AuthNoUser: tc.optional, LBRetryTime: time.Hour}
			if tc.local {
				cfg.AuthPairs = []string{client}
			}
			for _, p := range tc.parents {
				_, addr := startSPSTestService(t, Config{AuthPairs: []string{p.credentials}})
				cfg.ParentAddrs = append(cfg.ParentAddrs, p.prefix+addr)
			}
			_, addr := startSPSTestService(t, cfg)
			conn := cascadeDial(t, addr)
			cascadeGreet(t, conn, tc.login, 0, 2)
			cascadeCommand(t, conn, 1, startTestEcho(t))
			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			if got := string(spsReadExactly(t, conn, 4)); got != "ping" {
				t.Fatalf("SOCKS tunnel returned %q", got)
			}
		})
	}
}

func cascadeCommand(t *testing.T, conn net.Conn, command byte, target string) socks.Addr {
	t.Helper()
	addr := socks.ParseAddr(target)
	if addr == nil {
		t.Fatal("invalid fixture address")
	}
	if _, err := conn.Write(append([]byte{5, command, 0}, addr...)); err != nil {
		t.Fatal(err)
	}
	if got := spsReadExactly(t, conn, 3); !bytes.Equal(got, []byte{5, 0, 0}) {
		t.Fatalf("SOCKS command reply = %x", got)
	}
	bound, err := socks.ReadAddr(conn)
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

func cascadeUDPAssociate(t *testing.T, control net.Conn) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	packet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	relay, err := net.ResolveUDPAddr("udp4", cascadeCommand(t, control, 3, packet.LocalAddr().String()).String())
	if err != nil {
		t.Fatal(err)
	}
	return packet, relay
}

func cascadeUDPExchange(t *testing.T, packet *net.UDPConn, relay *net.UDPAddr, target, payload string) {
	t.Helper()
	if err := packet.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	data := socksUDPDatagram(t, target, []byte(payload))
	if _, err := packet.WriteToUDP(data, relay); err != nil {
		t.Fatal(err)
	}
	var buf [1024]byte
	n, from, err := packet.ReadFromUDP(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if from.String() != relay.String() || !bytes.Equal(buf[:n], data) {
		t.Fatalf("UDP echo or replying relay differed: got %x from %s", buf[:n], from)
	}
}

func TestSPSCascadeUDPAssociationCredentials(t *testing.T) {
	observed := make(chan string, 8)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		observed <- q.Get("user") + ":" + q.Get("pass")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(api.Close)
	upper, _ := startSPSTestService(t, Config{AuthURL: api.URL, UDPEnabled: true})
	var parents []*net.TCPListener
	for range 2 {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		parents = append(parents, ln)
	}
	_, addr := startSPSTestService(t, Config{
		ParentAddrs: []string{"socks5://fixed:parent@" + parents[0].Addr().String(), "socks5://" + parents[1].Addr().String()},
		UDPEnabled:  true, UDPFixed: true, LBMethod: "roundrobin", LBRetryTime: 40 * time.Millisecond,
	})
	// The third probe can only start after the two successful samples that
	// activate this parent. No client traffic has advanced the rotation yet.
	for _, ln := range parents {
		if err := ln.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			probe, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			probe.Close()
		}
		if err := ln.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		done := make(chan struct{})
		go func() {
			defer close(done)
			upper.acceptLoop(ctx, ln)
		}()
		t.Cleanup(func() {
			_ = ln.Close()
			<-done
		})
	}
	a, b := cascadeDial(t, addr), cascadeDial(t, addr)
	cascadeGreet(t, a, "first:one", 0, 2)
	pa, ra := cascadeUDPAssociate(t, a)
	cascadeGreet(t, b, "second:two", 2, 0)
	pb, rb := cascadeUDPAssociate(t, b)
	if ra.String() != rb.String() {
		t.Fatal("expected associations on the same UDP listener")
	}
	target := startTestUDPEcho(t)
	for i, tc := range []struct {
		client *net.UDPConn
		want   string
	}{{pa, "first:one"}, {pb, "fixed:parent"}, {pb, "second:two"}, {pa, "fixed:parent"}} {
		cascadeUDPExchange(t, tc.client, ra, target, fmt.Sprintf("packet-%d", i))
		for range 2 {
			select {
			case got := <-observed:
				if got != tc.want {
					t.Fatal("upper received credentials from another endpoint or association")
				}
			default:
				t.Fatal("UDP reply arrived without upstream authentication")
			}
		}
	}
}

func TestSPSCascadeRequiresLocalAuthorization(t *testing.T) {
	var contacted atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		contacted.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(peer.Close)
	_, addr := startSPSTestService(t, Config{
		ParentAddrs: []string{peer.URL}, ParentAuth: "valid:parent",
		AuthPairs: []string{"guest:correct"}, LBRetryTime: time.Hour,
	})
	target := peer.Listener.Addr().String()
	httpClient := cascadeDial(t, addr)
	if _, err := fmt.Fprintf(httpClient, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(httpClient), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("bad local Basic credentials returned %d", resp.StatusCode)
	}
	socksClient := cascadeDial(t, addr)
	if _, err := socksClient.Write([]byte{5, 2, 0, 2}); err != nil {
		t.Fatal(err)
	}
	if got := spsReadExactly(t, socksClient, 2); !bytes.Equal(got, []byte{5, 2}) {
		t.Fatalf("required local method = %x", got)
	}
	if _, err := socksClient.Write([]byte{1, 1, 'u', 1, 'p'}); err != nil {
		t.Fatal(err)
	}
	if got := spsReadExactly(t, socksClient, 2); got[0] != 1 || got[1] == 0 {
		t.Fatalf("bad local RFC1929 credentials returned %x", got)
	}
	if contacted.Load() != 0 {
		t.Fatal("local rejection contacted the upstream or target")
	}
}

func TestSPSCascadeHTTPParentReceivesOnlyRepresentableIdentity(t *testing.T) {
	var calls atomic.Int32
	upper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("guest:p:ass"))
		values := r.Header.Values("Proxy-Authorization")
		if r.Method != http.MethodConnect || len(values) != 1 || values[0] != want {
			t.Error("HTTP parent received an incorrect CONNECT or Basic field")
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	t.Cleanup(upper.Close)
	_, address := startSPSTestService(t, Config{ParentAddrs: []string{upper.URL}, LBRetryTime: time.Hour})
	for i, tc := range []struct{ user, pass string }{{"guest", "p:ass"}, {"guest:other", "pass"}} {
		c := cascadeDial(t, address)
		if _, err := c.Write([]byte{5, 2, 0, 2}); err != nil {
			t.Fatal(err)
		}
		if got := spsReadExactly(t, c, 2); !bytes.Equal(got, []byte{5, 2}) {
			t.Fatalf("offered method selection = %x", got)
		}
		login := append([]byte{1, byte(len(tc.user))}, tc.user...)
		login = append(login, byte(len(tc.pass)))
		if _, err := c.Write(append(login, tc.pass...)); err != nil {
			t.Fatal(err)
		}
		if got := spsReadExactly(t, c, 2); !bytes.Equal(got, []byte{1, 0}) {
			t.Fatalf("RFC1929 result = %x", got)
		}
		target := socks.ParseAddr(upper.Listener.Addr().String())
		if _, err := c.Write(append([]byte{5, 1, 0}, target...)); err != nil {
			t.Fatal(err)
		}
		if got := spsReadExactly(t, c, 10); got[0] != 5 || got[1] == 0 {
			t.Fatalf("unexpected successful CONNECT in case %d", i)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("HTTP parent saw %d requests after case %d, want 1", got, i)
		}
	}
}
