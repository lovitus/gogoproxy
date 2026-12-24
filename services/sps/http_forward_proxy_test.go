package sps

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestSPSHTTPForwardProxyPost(t *testing.T) {
	const path = "/items%2F42?format=a%2Bb"
	const payload = "one order"
	const tenant = "tenant:local"
	const peer = "upper:configured"
	challenges := []string{`Basic realm="parent"`, `Bearer realm="private"`}
	for _, tc := range []struct {
		name       string
		status     int
		originForm bool
	}{
		{"created", http.StatusCreated, false},
		{"parent challenge", http.StatusProxyAuthRequired, true},
		{"connection lost after upload", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests, uploads, direct atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				direct.Add(1)
				w.WriteHeader(http.StatusConflict)
			}))
			t.Cleanup(origin.Close)
			host := origin.Listener.Addr().String()
			absolute := origin.URL + path
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method == http.MethodConnect {
					http.Error(w, "tunneling disabled", http.StatusForbidden)
					return
				}
				if r.Method != http.MethodPost || r.RequestURI != absolute || r.Host != host {
					t.Errorf("parent received %s %q for Host %q", r.Method, r.RequestURI, r.Host)
				}
				want := "Basic " + base64.StdEncoding.EncodeToString([]byte(peer))
				if !slices.Equal(r.Header.Values("Proxy-Authorization"), []string{want}) ||
					r.Header.Get("Authorization") != "Bearer for-origin" || r.Header.Get("X-Client-Hop") != "" {
					t.Error("incorrect proxy credentials, origin credentials or hop headers at parent")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != payload {
					t.Errorf("parent POST body = %q, err = %v", body, err)
					return
				}
				uploads.Add(1)
				if tc.status == 0 {
					// The parent accepted the operation but lost its response.
					panic(http.ErrAbortHandler)
				}
				if tc.status == http.StatusProxyAuthRequired {
					for _, value := range challenges {
						w.Header().Add("Proxy-Authenticate", value)
					}
				}
				w.Header().Set("X-Receipt", "from-parent")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "parent response")
			}))
			t.Cleanup(parent.Close)
			_, addr := startSPSTestService(t, Config{
				ParentAddrs: []string{"http://" + peer + "@" + parent.Listener.Addr().String()},
				ParentAuth:  "pool:fallback",
				AuthPairs:   []string{tenant},
			})
			target := absolute
			if tc.originForm {
				target = path
			}
			conn := cascadeDial(t, addr)
			_, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n"+
				"Connection: Proxy-Authorization, X-Client-Hop\r\nX-Client-Hop: remove\r\nAuthorization: Bearer for-origin\r\n"+
				"Content-Length: %d\r\n\r\n%s", target, host, base64.StdEncoding.EncodeToString([]byte(tenant)), len(payload), payload)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
			if resp != nil {
				defer resp.Body.Close()
			}
			if tc.status == 0 {
				if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("reading interrupted exchange: %v", err)
				}
				if err == nil && resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("lost upstream response returned %d", resp.StatusCode)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != tc.status || string(body) != "parent response" || resp.Header.Get("X-Receipt") != "from-parent" {
					t.Fatalf("downstream received %d %q, err = %v", resp.StatusCode, body, err)
				}
				if tc.status == http.StatusProxyAuthRequired && !slices.Equal(resp.Header.Values("Proxy-Authenticate"), challenges) {
					t.Error("downstream lost the parent's challenges")
				}
			}
			if requests.Load() != 1 || uploads.Load() != 1 || direct.Load() != 0 {
				t.Fatalf("parent requests %d, completed POSTs %d, direct origin requests %d", requests.Load(), uploads.Load(), direct.Load())
			}
		})
	}
}

func TestSPSHTTPForwardProxyIPv6Authority(t *testing.T) {
	parent, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	_, addr := startSPSTestService(t, Config{ParentAddrs: []string{parent.Addr().String()}})
	for _, tc := range []struct {
		host, firstLine string
		status          int
	}{
		{"[2001:db8::7]:81", "GET http://[2001:db8::7]:81/view HTTP/1.1", http.StatusForbidden},
		{"2001:db8::7", "CONNECT [2001:db8::7]:80 HTTP/1.1", http.StatusBadGateway},
		{"[fe80::7%test]:81", "CONNECT [fe80::7%test]:81 HTTP/1.1", http.StatusBadGateway},
	} {
		t.Run(tc.host, func(t *testing.T) {
			conn := cascadeDial(t, addr)
			if _, err := fmt.Fprintf(conn, "GET /view HTTP/1.1\r\nHost: %s\r\n\r\n", tc.host); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(4 * time.Second)
			if err := parent.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			peer, err := parent.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			r := textproto.NewReader(bufio.NewReader(peer))
			if line, err := r.ReadLine(); err != nil || line != tc.firstLine {
				t.Fatalf("parent request line %q, want %q, err = %v", line, tc.firstLine, err)
			}
			if _, err := r.ReadMIMEHeader(); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(peer, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("downstream status %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}
}

func TestSPSHTTPForwardProxyRouting(t *testing.T) {
	const path = "/article?rev=2"
	for _, tc := range []struct {
		name, host, allowed string
		denied              bool
	}{
		{"rewritten target keeps virtual host", "store.test", "store.test", false},
		{"denied original points to allowed origin", "blocked.test", "127.0.0.1", true},
		{"unmatched rule uses forward proxy", "", "127.0.0.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var parentCalls, originCalls atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originCalls.Add(1)
				if len(r.Header.Values("Proxy-Authorization")) != 0 || r.Header.Get("Authorization") != "Bearer for-origin" {
					t.Error("incorrect credentials at origin")
				}
				w.Header().Set("X-Origin-Host", r.Host)
				_, _ = io.WriteString(w, r.RequestURI)
			}))
			t.Cleanup(origin.Close)
			backend := origin.Listener.Addr().String()
			host, parentTarget := tc.host, backend
			if host == "" {
				host, parentTarget = backend, origin.URL+path
			}
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				parentCalls.Add(1)
				q := r.URL.Query()
				if tc.denied || q.Get("target") != parentTarget || q.Get("user") != "peer" || q.Get("pass") != "configured" {
					t.Error("unexpected parent destination or credentials")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)
			_, parent := startSPSTestService(t, Config{AuthURL: api.URL})
			_, addr := startSPSTestService(t, Config{
				ParentAddrs: []string{"http://peer:configured@" + parent},
				OnlyFile:    "str://" + tc.allowed,
				RewriteFile: "str://store.test:80=" + backend + ",blocked.test:80=" + backend,
			})
			conn := cascadeDial(t, addr)
			if _, err := fmt.Fprintf(conn, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer for-origin\r\n\r\n", host, path, host); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if tc.denied {
				if resp.StatusCode != http.StatusForbidden || parentCalls.Load() != 0 || originCalls.Load() != 0 {
					t.Fatalf("ACL returned %d, parent requests %d, origin requests %d", resp.StatusCode, parentCalls.Load(), originCalls.Load())
				}
				return
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != path || resp.Header.Get("X-Origin-Host") != host ||
				parentCalls.Load() != 1 || originCalls.Load() != 1 {
				t.Fatalf("forwarded response %d %q, Host %q, parent requests %d, origin requests %d, err = %v",
					resp.StatusCode, body, resp.Header.Get("X-Origin-Host"), parentCalls.Load(), originCalls.Load(), err)
			}
		})
	}
}

func TestSPSHTTPForwardProxyHostHeader(t *testing.T) {
	const authority = "origin.example.test:8080"
	for _, tc := range []struct {
		name             string
		useParent        bool
		disableProxyHost bool
		wantHeader       string
	}{
		{"parent-default-sends-proxy-host", true, false, authority},
		{"parent-disabled-omits-proxy-host", true, true, ""},
		{"direct-origin-never-receives-proxy-host", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan []string, 1)
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- append([]string(nil), r.Header.Values("Proxy-Host")...)
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "ok")
			}))
			t.Cleanup(peer.Close)

			cfg := Config{DisableProxyHost: tc.disableProxyHost}
			host := peer.Listener.Addr().String()
			if tc.useParent {
				cfg.ParentAddrs = []string{peer.URL}
				cfg.ParentProto = "http"
				host = authority
			}
			_, addr := startSPSTestService(t, cfg)
			conn := cascadeDial(t, addr)
			if _, err := fmt.Fprintf(conn, "GET http://%s/check HTTP/1.1\r\nHost: %s\r\nProxy-Host: spoof.test\r\n\r\n", host, host); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			got := <-seen
			if tc.wantHeader == "" {
				if len(got) != 0 {
					t.Fatalf("Proxy-Host = %v, want absent", got)
				}
			} else if len(got) != 1 || got[0] != tc.wantHeader {
				t.Fatalf("Proxy-Host = %v, want [%q]", got, tc.wantHeader)
			}
		})
	}
}
