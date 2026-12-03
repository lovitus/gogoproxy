package sps

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/services/socks5"
)

func TestSOCKS5AnonymousMethodRequiresApproval(t *testing.T) {
	origin := startTestEcho(t)
	for _, entry := range []struct{ name, spsFlag string }{
		{"socks", "0"},
		{"sps", "1"},
	} {
		for _, tc := range []struct {
			name       string
			httpStatus int
			occupyIP   bool
			wantMethod byte
		}{
			{"approved", http.StatusNoContent, false, 0x00},
			{"forbidden", http.StatusForbidden, false, 0xff},
			{"HTTP 200 is not approval", http.StatusOK, false, 0xff},
			{"callback timeout", 0, false, 0xff},
			{"IP connection limit reached", http.StatusNoContent, true, 0xff},
		} {
			t.Run(entry.name+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					q := r.URL.Query()
					if r.Method != http.MethodGet || q.Get("service") != "socks" || q.Get("sps") != entry.spsFlag ||
						!q.Has("user") || q.Get("user") != "" || !q.Has("pass") || q.Get("pass") != "" {
						t.Error("callback did not receive the anonymous SOCKS identity for this service")
					}
					if tc.httpStatus == 0 {
						// Let the real auth client's deadline abort the HTTP request.
						select {
						case <-r.Context().Done():
						case <-t.Context().Done():
						}
						return
					}
					if tc.occupyIP {
						w.Header().Set("ipconns", "1")
					}
					w.WriteHeader(tc.httpStatus)
				}))
				t.Cleanup(api.Close)

				address := startSOCKSAuthProxy(t, entry.name, Config{
					AuthURL: api.URL, AuthNoUser: true, Timeout: 2 * time.Second,
				})

				var admitted net.Conn
				wantCalls := int32(1)
				if tc.occupyIP {
					admitted = cascadeDial(t, address)
					cascadeGreet(t, admitted, "")
					cascadeCommand(t, admitted, 1, origin)
					wantCalls++
				}

				conn := cascadeDial(t, address)
				if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
					t.Fatal(err)
				}
				if got := spsReadExactly(t, conn, 2); !bytes.Equal(got, []byte{5, tc.wantMethod}) {
					t.Fatalf("first SOCKS reply = %x, want 05 %02x", got, tc.wantMethod)
				}
				if tc.wantMethod == 0x00 {
					cascadeCommand(t, conn, 1, origin)
					admitted = conn
				} else {
					var extra [1]byte
					if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
						t.Fatalf("after refusal read %d bytes, err = %v, want EOF", n, err)
					}
				}
				if admitted != nil {
					const payload = "anonymous tunnel"
					if _, err := io.WriteString(admitted, payload); err != nil {
						t.Fatal(err)
					}
					if got := spsReadExactly(t, admitted, len(payload)); string(got) != payload {
						t.Fatalf("origin echo = %q, want %q", got, payload)
					}
				}
				if got := calls.Load(); got != wantCalls {
					t.Fatalf("auth callbacks = %d, want %d", got, wantCalls)
				}
			})
		}
	}
}

func TestSOCKS5AuthCallbackDeadline(t *testing.T) {
	const handshakeTimeout = 500 * time.Millisecond
	tcpOrigin, udpOrigin := startTestEcho(t), startTestUDPEcho(t)
	for _, entry := range []struct{ service, spsFlag string }{{"socks", "0"}, {"sps", "1"}} {
		for _, tc := range []struct {
			name     string
			slowCall int32
			status   int
			idle     bool
		}{
			{"RFC1929 approval", 1, http.StatusNoContent, false},
			{"RFC1929 idle after approval", 1, http.StatusNoContent, true},
			{"RFC1929 refusal", 1, http.StatusForbidden, false},
			{"RFC1929 API timeout", 1, 0, false},
			{"UDP approval", 2, http.StatusNoContent, false},
			{"UDP refusal", 2, http.StatusForbidden, false},
			{"UDP API timeout", 2, 0, false},
		} {
			t.Run(entry.service+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				var wantEndpoints atomic.Value
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					call := calls.Add(1)
					q := r.URL.Query()
					endpoints := [2]string{q.Get("client_addr"), q.Get("local_addr")}
					if q.Get("user") != "member" || q.Get("pass") != "p" || q.Get("ip") != "127.0.0.1" ||
						wantEndpoints.Load() != endpoints ||
						q.Get("service") != "socks" || q.Get("sps") != entry.spsFlag || !q.Has("target") || q.Get("target") != "" {
						t.Error("unexpected SOCKS identity, endpoint addresses, service or target in callback")
					}
					if call != tc.slowCall {
						w.WriteHeader(http.StatusNoContent)
						return
					}
					if tc.status == 0 {
						select {
						case <-r.Context().Done():
						case <-t.Context().Done():
						}
						return
					}
					// Start the delay inside the selected callback, after the client has
					// sent the entire frame and the proxy has set its handshake deadline.
					select {
					case <-time.After(2 * handshakeTimeout):
						w.WriteHeader(tc.status)
					case <-r.Context().Done():
						t.Error("auth request expired before the scripted decision")
					}
				}))
				t.Cleanup(api.Close)
				addr := startSOCKSAuthProxy(t, entry.service, Config{
					AuthURL: api.URL, AuthCache: time.Hour, UDPEnabled: true, Timeout: handshakeTimeout,
				})
				conn := cascadeDial(t, addr)
				wantEndpoints.Store([2]string{conn.LocalAddr().String(), conn.RemoteAddr().String()})
				if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
					t.Fatal(err)
				}
				if got := spsReadExactly(t, conn, 2); !bytes.Equal(got, []byte{5, 2}) {
					t.Fatalf("method selection = %x, want 05 02", got)
				}
				if _, err := io.WriteString(conn, "\x01\x06member\x01p"); err != nil {
					t.Fatal(err)
				}
				wantLogin := [2]byte{1, 0}
				if tc.slowCall == 1 && tc.status != http.StatusNoContent {
					wantLogin[1] = 1
				}
				var login [2]byte
				if n, err := io.ReadFull(conn, login[:]); err != nil || login != wantLogin {
					t.Fatalf("RFC1929 reply = %x, err %v, want %x", login[:n], err, wantLogin)
				}
				switch {
				case tc.slowCall == 1 && wantLogin[1] == 0 && !tc.idle:
					cascadeCommand(t, conn, 1, tcpOrigin)
					if _, err := io.WriteString(conn, "ping"); err != nil {
						t.Fatal(err)
					}
					if got := spsReadExactly(t, conn, 4); string(got) != "ping" {
						t.Fatalf("TCP origin echo = %q", got)
					}
				case tc.slowCall == 2 && tc.status == http.StatusNoContent:
					packet, relay := cascadeUDPAssociate(t, conn)
					cascadeUDPExchange(t, packet, relay, udpOrigin, "approved association")
				case tc.slowCall == 2:
					want := []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}
					if got := requestSocksUDPAssociate(t, conn); !bytes.Equal(got, want) {
						t.Fatalf("UDP refusal = %x, want %x", got, want)
					}
				}
				if tc.idle || tc.status != http.StatusNoContent {
					if err := conn.SetReadDeadline(time.Now().Add(3 * handshakeTimeout)); err != nil {
						t.Fatal(err)
					}
					var b [1]byte
					if n, err := conn.Read(b[:]); n != 0 || err != io.EOF {
						t.Fatalf("after final reply: read %d bytes, err %v, want EOF", n, err)
					}
				}
				if got := calls.Load(); got != tc.slowCall {
					t.Fatalf("%d auth calls, want %d", got, tc.slowCall)
				}
			})
		}
	}
}

func startSOCKSAuthProxy(t *testing.T, entry string, cfg Config) string {
	t.Helper()
	if entry == "sps" {
		_, address := startSPSTestService(t, cfg)
		return address
	}
	address := freeTCPAddr(t)
	svc, err := socks5.New(socks5.Config{
		LocalAddrs: []string{address}, LocalType: "tcp", Timeout: cfg.Timeout,
		AuthURL: cfg.AuthURL, AuthNoUser: cfg.AuthNoUser, AuthCache: cfg.AuthCache, UDPEnabled: cfg.UDPEnabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return address
}
