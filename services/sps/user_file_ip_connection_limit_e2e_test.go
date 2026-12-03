package sps

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/socks"

	httpservice "goproxy/services/http"
	"goproxy/services/socks5"
	"goproxy/utils"
)

func TestUserFileConnectionLimitPrecedesIPLimit(t *testing.T) {
	dir := t.TempDir()
	users, limits := filepath.Join(dir, "users"), filepath.Join(dir, "ip.limit")
	if err := os.WriteFile(users, []byte("member:p:2:0:\nshared-a:p:0:0:\nshared-b:p:0:0:\ndenied:p:0:0:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(limits, []byte("127.0.0.1:1:0:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unmatched := filepath.Join(dir, "other-ip.limit")
	if err := os.WriteFile(unmatched, []byte("192.0.2.1:2:0:\n127.0.0.1:0:0:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	twoPerIP := filepath.Join(dir, "two-per-ip.limit")
	if err := os.WriteFile(twoPerIP, []byte("127.0.0.1:2:0:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := startTestEcho(t)
	var apiCalls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		q := r.URL.Query()
		if q.Get("user") == "" || q.Get("ip") != "127.0.0.1" || q.Get("pass") != "p" {
			t.Error("auth API received unexpected client credentials or source IP")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(api.Close)

	for _, entry := range []struct{ service, first, second string }{
		{"http", "http", "http"},
		{"socks", "socks", "socks"},
		{"sps", "socks", "http"},
	} {
		for _, mode := range []struct{ name, apiURL string }{{"files", ""}, {"files_and_api_204", api.URL}} {
			t.Run(entry.service+"/"+mode.name, func(t *testing.T) {
				svc, addr := startFileLimitProxy(t, entry.service, users, limits, mode.apiURL, 0)
				dial := func() net.Conn { return cascadeDial(t, addr) }
				connect := func(raw net.Conn, protocol, user string, wantOpen bool) net.Conn {
					t.Helper()
					before := apiCalls.Load()
					conn := fileLimitTunnel(t, raw, protocol, target, user)
					var want int32
					if mode.apiURL != "" {
						want = 1
					}
					if got := apiCalls.Load() - before; got != want {
						t.Fatalf("%s for %s: %d API calls, want %d", protocol, user, got, want)
					}
					if (conn != nil) != wantOpen {
						t.Fatalf("%s for %s: tunnel open = %t, want %t", protocol, user, conn != nil, wantOpen)
					}
					return conn
				}

				// Fill the IP limit first. A valid user-file limit can still admit
				// member on this IP, up to member's own limit.
				raw, sharedDone := fileLimitClient(t, svc, addr)
				shared := connect(raw, entry.second, "shared-a", true)
				connect(dial(), entry.first, "shared-b", false)
				raw, memberDone := fileLimitClient(t, svc, addr)
				first := connect(raw, entry.first, "member", true)
				raw, secondDone := fileLimitClient(t, svc, addr)
				second := connect(raw, entry.second, "member", true)
				connect(dial(), entry.second, "member", false)
				checkFileLimitEcho(t, first)
				checkFileLimitEcho(t, second)
				checkFileLimitEcho(t, shared)

				if svc != nil {
					finishFileLimitTunnel(t, shared, sharedDone)
					// Only member's two established connections still occupy this IP.
					connect(dial(), entry.first, "shared-b", false)
					finishFileLimitTunnel(t, first, memberDone)
					finishFileLimitTunnel(t, second, secondDone)
					connect(dial(), entry.first, "shared-b", true)
					connect(dial(), entry.second, "member", true)
					connect(dial(), entry.first, "member", true)
				}
			})
		}
		for _, tc := range []struct {
			name, users, ips string
			holders          []string
			fallback         string
		}{
			{"global_only", "", "", []string{""}, ""},
			{"configured_without_quota", users, unmatched, []string{"shared-a"}, "shared-b"},
			{"user_file", users, unmatched, []string{"member", "member"}, "shared-b"},
			{"ip_file", users, twoPerIP, []string{"shared-a", "shared-b"}, ""},
			{"api_ip", "", "", []string{"ip-a", "ip-b"}, "plain"},
		} {
			t.Run(entry.service+"/global_max_conns_one/"+tc.name, func(t *testing.T) {
				origin := fileLimitEchoListener(t)
				target := origin.Addr().String()
				calls := make(chan url.Values, 1)
				var apiURL string
				if tc.holders[0] != "" {
					api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						q := r.URL.Query()
						select {
						case calls <- q:
						default:
							t.Error("duplicate quota callback")
						}
						switch q.Get("user") {
						case "denied":
							w.WriteHeader(http.StatusForbidden)
							return
						case "ip-a", "ip-b":
							w.Header().Set("ipconns", "2")
						}
						w.WriteHeader(http.StatusNoContent)
					}))
					t.Cleanup(func() {
						api.Close()
						if len(calls) != 0 {
							t.Error("auth callback without a matching client")
						}
					})
					apiURL = api.URL
				}
				_, addr := startFileLimitProxy(t, entry.service, tc.users, tc.ips, apiURL, 1)
				connect := func(protocol, user string) (net.Conn, int) {
					t.Helper()
					raw := cascadeDial(t, addr)
					conn, reply := fileLimitConnect(t, raw, protocol, target, user)
					if apiURL != "" {
						wantTarget := target
						if protocol == "socks" {
							wantTarget = ""
						}
						select {
						case q := <-calls:
							if q.Get("user") != user || q.Get("pass") != "p" || q.Get("ip") != "127.0.0.1" ||
								q.Get("client_addr") != raw.LocalAddr().String() || q.Get("local_addr") != addr ||
								q.Get("service") != protocol || !q.Has("target") || q.Get("target") != wantTarget {
								t.Fatal("quota callback did not describe the current connection")
							}
						default:
							t.Fatalf("%s for %q ended without authentication", protocol, user)
						}
					}
					if conn != nil {
						fileLimitAcceptEcho(t, origin, conn)
					} else {
						_ = raw.Close()
					}
					return conn, reply
				}
				open := func(protocol, user string) net.Conn {
					t.Helper()
					conn, reply := connect(protocol, user)
					if conn == nil {
						t.Fatalf("%s for %q refused with %d before its selected limit", protocol, user, reply)
					}
					return conn
				}
				reject := func(protocol, user string, identityLimit bool) {
					t.Helper()
					conn, reply := connect(protocol, user)
					if conn != nil {
						t.Fatalf("%s for %q reached the origin at its limit", protocol, user)
					}
					checkFileLimitRefusal(t, protocol, reply, identityLimit)
				}

				first := open(entry.first, tc.holders[0])
				// Every client matches the positive loopback rule in the IP-file case.
				hasFallback := tc.name != "ip_file"
				if tc.name == "configured_without_quota" {
					protocols := []string{entry.second}
					if entry.first != entry.second {
						protocols = append(protocols, entry.first)
					}
					for _, protocol := range protocols {
						conn, reply := connect(protocol, "denied")
						want := http.StatusProxyAuthRequired
						if protocol == "socks" {
							want = fileLimitLoginRefused
						}
						if conn != nil || reply != want {
							t.Fatalf("API 403 with global limit full: %s reply %d, want %d", protocol, reply, want)
						}
					}
				}
				if hasFallback {
					// No other tunnel has been opened or released. The first holder
					// alone must fill the global slot, including an identity admission.
					reject(entry.second, tc.fallback, false)
				}
				var second net.Conn
				if len(tc.holders) == 2 {
					second = open(entry.second, tc.holders[1]) // Global is full; the matching limit is two.
					reject(entry.first, tc.holders[0], true)
					checkFileLimitEcho(t, second)
				}
				checkFileLimitEcho(t, first)
				finishFileLimitTunnel(t, first, nil)
				if second != nil {
					if hasFallback {
						reject(entry.first, tc.fallback, false) // The other identity admission still counts.
					}
					checkFileLimitEcho(t, second)
					finishFileLimitTunnel(t, second, nil)
				}

				user := tc.fallback
				if !hasFallback {
					user = tc.holders[1]
				}
				// A relay can send FIN just before its handler releases the slot.
				// Allow one later attempt only for a capacity refusal.
				conn, reply := connect(entry.second, user)
				if conn == nil {
					checkFileLimitRefusal(t, entry.second, reply, !hasFallback)
					select {
					case <-time.After(30 * time.Second):
						open(entry.second, user)
					case <-t.Context().Done():
						t.Fatal(t.Context().Err())
					}
				}
			})
		}
	}
}

func TestEstablishedTCPCountsTowardLaterConnectionLimit(t *testing.T) {
	target := startTestEcho(t)
	for _, tc := range []struct{ service, first, next, field, peer string }{
		{"http", "http", "http", "userconns", "member"},
		{"socks", "socks", "socks", "ipconns", "neighbour"},
		{"sps", "http", "socks", "userconns", "member"},
		{"sps", "socks", "http", "ipconns", "neighbour"},
	} {
		t.Run(tc.service+"/"+tc.field, func(t *testing.T) {
			var calls atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wantUser := "member"
				if calls.Add(1) > 1 {
					wantUser = tc.peer
					w.Header().Set(tc.field, "1")
				} else if tc.field == "userconns" {
					w.Header().Set(tc.field, "0")
				}
				q := r.URL.Query()
				if q.Get("user") != wantUser || q.Get("ip") != "127.0.0.1" {
					t.Error("unexpected identity at quota callback")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)
			svc, addr := startFileLimitProxy(t, tc.service, "", "", api.URL, 0)
			raw, done := fileLimitClient(t, svc, addr)
			held := fileLimitTunnel(t, raw, tc.first, target, "member")
			if held == nil {
				t.Fatal("unrestricted connection did not reach the echo server")
			}
			dialPeer := func() net.Conn {
				return fileLimitTunnel(t, cascadeDial(t, addr), tc.next, target, tc.peer)
			}
			second := dialPeer()
			if got := calls.Load(); got != 2 {
				t.Fatalf("expected two independently approved connections, got %d callbacks", got)
			}
			checkFileLimitEcho(t, held)
			if second != nil {
				t.Fatalf("%s=1 admitted a second live tunnel", tc.field)
			}
			if done != nil {
				finishFileLimitTunnel(t, held, done)
				if dialPeer() == nil || calls.Load() != 3 {
					t.Fatal("the first connection's released slot did not admit the next tunnel")
				}
			}
		})
	}
}

func startFileLimitProxy(t *testing.T, service, users, limits, apiURL string, maxConns int64) (*Service, string) {
	t.Helper()
	if service == "sps" {
		return startSPSTestService(t, Config{AuthFile: users, IPLimitFile: limits, AuthURL: apiURL, MaxConns: maxConns})
	}
	addr := freeTCPAddr(t)
	var svc interface {
		Start(context.Context) error
		Stop()
	}
	var err error
	switch service {
	case "http":
		svc, err = httpservice.New(httpservice.Config{
			LocalType: "tcp", LocalAddrs: []string{addr},
			AuthFile: users, IPLimitFile: limits, AuthURL: apiURL, MaxConns: maxConns,
		})
	case "socks":
		svc, err = socks5.New(socks5.Config{
			LocalType: "tcp", LocalAddrs: []string{addr},
			AuthFile: users, IPLimitFile: limits, AuthURL: apiURL, MaxConns: maxConns,
		})
	default:
		t.Fatalf("unknown proxy service %q", service)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return nil, addr
}

// Only SPS exposes its handler in this package. Run the selected TCP connection
// through the same service and signal after dispatch has run its deferred releases.
func fileLimitClient(t *testing.T, svc *Service, addr string) (net.Conn, <-chan struct{}) {
	t.Helper()
	if svc == nil {
		return cascadeDial(t, addr), nil
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ln.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client := cascadeDial(t, ln.Addr().String())
	peer, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	ctx := t.Context()
	svc.workers.Go(func() {
		defer close(done)
		svc.dispatch(ctx, peer)
	})
	return client, done
}

func finishFileLimitTunnel(t *testing.T, conn net.Conn, handlerDone <-chan struct{}) {
	t.Helper()
	if err := utils.CloseWrite(conn); err != nil {
		t.Fatal(err)
	}
	if handlerDone != nil {
		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Fatal("proxy handler did not return after the client half-close")
		}
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("completed echo tunnel: read %d bytes, error %v; want EOF", n, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

// A nil connection denotes a quota refusal after presenting valid credentials.
func fileLimitTunnel(t *testing.T, conn net.Conn, protocol, target, user string) net.Conn {
	t.Helper()
	tunnel, reply := fileLimitConnect(t, conn, protocol, target, user)
	if tunnel == nil {
		_ = conn.Close()
		checkFileLimitRefusal(t, protocol, reply, true)
		return nil
	}
	if protocol == "http" && reply != http.StatusOK {
		t.Fatalf("HTTP CONNECT for %s: status %d", user, reply)
	}
	checkFileLimitEcho(t, tunnel)
	return tunnel
}

// A zero refusal is a peer close without a CONNECT reply. An RFC1929
// refusal must remain distinguishable from a close after a successful login.
const fileLimitLoginRefused = -1

func fileLimitConnect(t *testing.T, conn net.Conn, protocol, target, user string) (net.Conn, int) {
	t.Helper()
	br := bufio.NewReader(conn)
	var request []byte
	if protocol == "http" {
		request = []byte(fileLimitConnectRequest(target, user))
	} else {
		if user == "" {
			if err := utils.WriteFull(conn, []byte{5, 1, 0}); err != nil && !fileLimitPeerClosed(err) {
				t.Fatal(err)
			}
			if _, err := br.Peek(1); fileLimitPeerClosed(err) {
				return nil, 0
			} else if err != nil {
				t.Fatal(err)
			}
			if got := spsReadExactly(t, br, 2); got[0] != 5 || got[1] != 0 {
				t.Fatalf("anonymous SOCKS method selection = %x", got)
			}
		} else {
			if err := utils.WriteFull(conn, []byte{5, 1, 2}); err != nil {
				t.Fatal(err)
			}
			if got := spsReadExactly(t, conn, 2); got[0] != 5 || got[1] != 2 {
				t.Fatalf("SOCKS method for %s = %x, want 0502", user, got)
			}
			login := append([]byte{1, byte(len(user))}, user...)
			if err := utils.WriteFull(conn, append(login, 1, 'p')); err != nil {
				t.Fatal(err)
			}
			got := spsReadExactly(t, conn, 2)
			if got[0] != 1 {
				t.Fatalf("invalid RFC1929 reply %x", got)
			}
			if got[1] != 0 {
				fileLimitRequireClose(t, br)
				return nil, fileLimitLoginRefused
			}
		}
		request = append([]byte{5, 1, 0}, socks.ParseAddr(target)...)
	}
	if err := utils.WriteFull(conn, request); err != nil && !fileLimitPeerClosed(err) {
		t.Fatal(err)
	}
	// Peek first so a truncated HTTP or SOCKS reply cannot pass as a bare close.
	if _, err := br.Peek(1); fileLimitPeerClosed(err) {
		return nil, 0
	} else if err != nil {
		t.Fatal(err)
	}
	var reply int
	if protocol == "http" {
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		reply = resp.StatusCode
		if reply >= 200 && reply < 300 {
			return &utils.ReaderConn{Conn: conn, Reader: br}, reply
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		header := spsReadExactly(t, br, 3)
		if header[0] != 5 || header[2] != 0 || header[1] > 8 {
			t.Fatalf("invalid SOCKS CONNECT reply %x", header)
		}
		if _, err := socks.ReadAddr(br); err != nil {
			t.Fatal(err)
		}
		reply = int(header[1])
		if reply == 0 {
			return &utils.ReaderConn{Conn: conn, Reader: br}, reply
		}
	}
	fileLimitRequireClose(t, br)
	return nil, reply
}

func fileLimitRequireClose(t *testing.T, br *bufio.Reader) {
	t.Helper()
	if b, err := br.ReadByte(); !fileLimitPeerClosed(err) {
		t.Fatalf("after proxy refusal got byte %02x, error %v; want peer close", b, err)
	}
}

func checkFileLimitRefusal(t *testing.T, protocol string, reply int, identityLimit bool) {
	t.Helper()
	if identityLimit {
		want := 0 // Named SOCKS completes RFC1929 and closes before a CONNECT reply.
		if protocol == "http" {
			want = http.StatusTooManyRequests
		}
		if reply != want {
			t.Fatalf("%s identity limit returned %d, want %d", protocol, reply, want)
		}
	} else if reply != 0 && !(protocol == "http" && reply == http.StatusTooManyRequests) &&
		!(protocol == "socks" && reply == 2) {
		t.Fatalf("%s global limit returned %d, want a capacity refusal or peer close", protocol, reply)
	}
}

func fileLimitConnectRequest(target, user string) string {
	field := ""
	if user != "" {
		field = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":p")) + "\r\n"
	}
	return fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, field)
}

func fileLimitPeerClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// Each successful CONNECT consumes exactly one accept and must echo on it.
// After service shutdown, even a dial with no payload remains observable here.
func fileLimitEchoListener(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer ln.Close()
		if err := ln.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			t.Error(err)
			return
		}
		extra, err := ln.AcceptTCP()
		if err == nil {
			extra.Close()
			t.Error("origin accepted an extra TCP connection")
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("checking the origin accept queue: %v", err)
		}
	})
	return ln
}

func fileLimitAcceptEcho(t *testing.T, origin *net.TCPListener, client net.Conn) {
	t.Helper()
	if err := origin.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	peer, err := origin.AcceptTCP()
	if err != nil {
		t.Fatalf("CONNECT succeeded without an origin accept: %v", err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	go func() {
		defer peer.Close()
		_, _ = io.Copy(peer, peer)
	}()
	checkFileLimitEcho(t, client)
}

func checkFileLimitEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	if got := string(spsReadExactly(t, conn, 4)); got != "ping" {
		t.Fatalf("tunnel echo = %q", got)
	}
}
