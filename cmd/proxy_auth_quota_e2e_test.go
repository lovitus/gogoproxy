package cmd

import (
	"bufio"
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
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/socks"

	"goproxy/utils"
)

func TestProxyAuthQuotaCLI(t *testing.T) {
	dir := t.TempDir()
	users, ips := filepath.Join(dir, "users"), filepath.Join(dir, "ip.limit")
	if err := os.WriteFile(users, []byte("member:p:2:0:\nshared-a:p:0:0:\nshared-b:p:0:0:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ips, []byte("127.0.0.1:1:0:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"http", "sps"} {
		t.Run("files/"+command, func(t *testing.T) {
			gates := map[string]chan struct{}{
				"/shared": make(chan struct{}), "/one": make(chan struct{}), "/two": make(chan struct{}),
			}
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := "origin " + r.URL.Path
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.(http.Flusher).Flush()
				if gate := gates[r.URL.Path]; gate != nil {
					select {
					case <-gate:
					case <-r.Context().Done():
						return
					case <-t.Context().Done():
						return
					}
				}
				_, _ = io.WriteString(w, body)
			}))
			t.Cleanup(origin.Close)
			entry := aliasCLIAddr(t)
			startAliasCLI(t, command, "-p", entry, "--auth-file", users, "--ip-limit", ips)
			request := func(user, path string, status int) func() {
				t.Helper()
				client := quotaCLIDial(t, entry)
				resp, reader := quotaCLIHTTP(t, client, http.MethodGet, origin.URL+path, user)
				if resp.StatusCode != status {
					t.Fatalf("%s %s: HTTP %d, want %d", user, path, resp.StatusCode, status)
				}
				return func() {
					t.Helper()
					if gate := gates[path]; gate != nil {
						close(gate)
					}
					if status == http.StatusOK {
						requireAliasOrigin(t, resp, path)
					} else {
						resp.Body.Close()
					}
					// The ordinary HTTP handler releases its quota before closing
					// this socket. A Content-Length body alone does not signal release.
					if _, err := reader.ReadByte(); err != io.EOF {
						t.Fatalf("%s: expected EOF after the response, got %v", path, err)
					}
					client.Close()
				}
			}
			shared := request("shared-a", "/shared", http.StatusOK)
			request("shared-b", "/fallback", http.StatusTooManyRequests)()
			first := request("member", "/one", http.StatusOK)
			second := request("member", "/two", http.StatusOK)
			request("member", "/third", http.StatusTooManyRequests)()
			first()
			request("member", "/third", http.StatusOK)()
			second()
			shared()
			request("shared-b", "/fallback", http.StatusOK)()
		})
		t.Run("api_veto/"+command, func(t *testing.T) {
			origin := quotaCLIOrigin(t)
			target := origin.Addr().String()
			var code atomic.Int32
			api, check := quotaCLIAuth(t, command, "http", "member", target, func(w http.ResponseWriter) {
				w.WriteHeader(int(code.Load()))
			})
			entry := aliasCLIAddr(t)
			startAliasCLI(t, command, "-p", entry, "--auth-file", users, "--auth-url", api)
			// The same valid local credentials and CONNECT target receive both decisions.
			for _, status := range []int{http.StatusNoContent, http.StatusForbidden} {
				code.Store(int32(status))
				client := quotaCLIDial(t, entry)
				resp, _ := quotaCLIHTTP(t, client, http.MethodConnect, "//"+target, "member")
				check(client)
				if status == http.StatusNoContent {
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("API 204: CONNECT returned HTTP %d", resp.StatusCode)
					}
					quotaCLIEcho(t, origin, client, "approved CONNECT")
				} else if resp.StatusCode != http.StatusProxyAuthRequired {
					t.Fatalf("API 403: CONNECT returned HTTP %d, want 407", resp.StatusCode)
				}
				client.Close()
				resp.Body.Close()
			}
		})
	}
	for _, command := range []string{"socks", "sps"} {
		for _, field := range []string{"userqps", "ipqps"} {
			t.Run("anonymous/"+command+"/"+field, func(t *testing.T) {
				origin := quotaCLIOrigin(t)
				var limit atomic.Int32
				api, check := quotaCLIAuth(t, command, "socks", "", "", func(w http.ResponseWriter) {
					w.Header().Set(field, strconv.Itoa(int(limit.Load())))
					w.WriteHeader(http.StatusNoContent)
				})
				entry := aliasCLIAddr(t)
				startAliasCLI(t, command, "-p", entry, "--auth-url", api, "--auth-nouser")
				want := [3]byte{0, 0, 0}
				if field == "ipqps" {
					want = [3]byte{0, 0xff, 0xff}
				}
				for trial := 0; trial < 3; trial++ {
					if trial > 0 {
						time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
					}
					second := time.Now().Unix()
					var got [3]byte
					for i, cap := range [...]int32{1, 1, 2} {
						limit.Store(cap)
						client := quotaCLIDial(t, entry)
						got[i] = quotaCLISOCKS(t, origin, client, fmt.Sprintf("attempt %d", i+1))
						check(client)
						client.Close()
					}
					if time.Now().Unix() != second {
						continue
					}
					if got != want {
						t.Fatalf("anonymous %s at limits 1,1,2: SOCKS methods %x, want %x", field, got, want)
					}
					return
				}
				t.Fatal("no complete three-connection sample in one QPS second")
			})
		}
	}
}

func quotaCLIDial(t *testing.T, entry string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", entry, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func quotaCLIHTTP(t *testing.T, conn net.Conn, method, target, user string) (*http.Response, *bufio.Reader) {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Close = method == http.MethodGet
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":p")))
	if err := req.WriteProxy(conn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		t.Fatalf("reading proxy %s reply: %v", method, err)
	}
	return resp, reader
}

func quotaCLIAuth(t *testing.T, command, protocol, user, target string, answer func(http.ResponseWriter)) (string, func(net.Conn)) {
	t.Helper()
	calls := make(chan url.Values, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/auth" {
			t.Error("unexpected auth callback method or path")
		}
		select {
		case calls <- r.URL.Query():
		default:
			t.Error("unexpected extra auth callback")
		}
		answer(w)
	}))
	t.Cleanup(func() {
		api.Close()
		if len(calls) != 0 {
			t.Error("auth callback without a matching client")
		}
	})
	sps, pass := "0", ""
	if command == "sps" {
		sps = "1"
	}
	if user != "" {
		pass = "p"
	}
	return api.URL + "/auth", func(conn net.Conn) {
		t.Helper()
		select {
		case q := <-calls:
			for k, want := range map[string]string{
				"service": protocol, "sps": sps, "target": target, "user": user, "pass": pass,
				"ip": "127.0.0.1", "client_addr": conn.LocalAddr().String(), "local_addr": conn.RemoteAddr().String(),
			} {
				if values := q[k]; len(values) != 1 || values[0] != want {
					t.Errorf("auth callback field %q did not match this connection", k)
				}
			}
		default:
			t.Error("proxy replied without an auth callback")
		}
	}
}

// Accept exactly one socket per successful CONNECT. Check the remaining kernel
// accept queue after the CLI child has exited, including dials that sent no data.
func quotaCLIOrigin(t *testing.T) *net.TCPListener {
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
		conn, err := ln.AcceptTCP()
		if err == nil {
			conn.Close()
			t.Error("unexpected TCP connection at the origin")
		} else if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("checking the origin accept queue: %v", err)
		}
	})
	return ln
}

func quotaCLIEcho(t *testing.T, origin *net.TCPListener, client net.Conn, message string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	if err := origin.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peer, err := origin.AcceptTCP()
	if err != nil {
		t.Fatalf("%s: origin accept: %v", message, err)
	}
	defer peer.Close()
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	exchange := func(from, to net.Conn, payload string) {
		t.Helper()
		if err := utils.WriteFull(from, []byte(payload)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(payload))
		if _, err := io.ReadFull(to, b); err != nil || string(b) != payload {
			t.Fatalf("%s: got %q, error %v", payload, b, err)
		}
	}
	exchange(client, peer, message)
	exchange(peer, client, "origin "+message)
}

func quotaCLISOCKS(t *testing.T, origin *net.TCPListener, client net.Conn, message string) byte {
	t.Helper()
	if err := utils.WriteFull(client, []byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(client, method[:]); err != nil || method[0] != 5 || (method[1] != 0 && method[1] != 0xff) {
		t.Fatalf("%s: SOCKS method reply %x, error %v", message, method, err)
	}
	connect := append([]byte{5, 1, 0}, socks.ParseAddr(origin.Addr().String())...)
	if method[1] == 0xff {
		// Offer the target even if the peer has already closed. A closed TCP
		// stream may yield FIN or a platform-specific reset after this write.
		_ = utils.WriteFull(client, connect)
		var b [1]byte
		n, err := client.Read(b[:])
		var op *net.OpError
		if n != 0 || !(errors.Is(err, io.EOF) || errors.As(err, &op) && !op.Timeout()) {
			t.Fatalf("%s: after method 05ff read %d bytes, error %v", message, n, err)
		}
		return method[1]
	}
	if err := utils.WriteFull(client, connect); err != nil {
		t.Fatal(err)
	}
	var reply [3]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply != [3]byte{5, 0, 0} {
		t.Fatalf("%s: after method 0500 CONNECT returned %x, error %v", message, reply, err)
	}
	if _, err := socks.ReadAddr(client); err != nil {
		t.Fatal(err)
	}
	quotaCLIEcho(t, origin, client, message)
	return method[1]
}
