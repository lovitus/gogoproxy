package sps

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	httpservice "goproxy/services/http"
	"goproxy/services/socks5"
	"goproxy/transport"
)

func TestHTTPProxyBasicAuthentication(t *testing.T) {
	const handshake = 500 * time.Millisecond
	const reply = "reply from the origin"
	basic := func(pair string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(pair)) }
	ipLimitFile := func(t *testing.T, upstream string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "ip.limit")
		if err := os.WriteFile(path, []byte("127.0.0.1:8:0:"+upstream+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var served atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		if r.Method != http.MethodGet || r.RequestURI != "/probe" || len(r.Header.Values("Proxy-Authorization")) != 0 {
			t.Error("origin received the wrong request or a proxy credential")
		}
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(origin.Close)

	for _, entry := range []struct{ service, sps string }{{"http", "0"}, {"sps", "1"}} {
		for _, tc := range []struct {
			name, mode string
			fields     []string
			user, pass string
			allow      bool
		}{
			{"missing", "required", nil, "", "", false},
			{"empty pair", "required", []string{basic(":")}, "", "", false},
			{"missing user", "required", []string{basic(":token")}, "", "", false},
			{"missing password", "required", []string{basic("member:")}, "", "", false},
			{"unpadded with colon in password", "required", []string{"bAsIc " + base64.RawStdEncoding.EncodeToString([]byte("member:p:ss"))}, "member", "p:ss", true},
			{"absent optional field", "optional", nil, "", "", true},
			{"optional empty password", "optional", []string{basic("member:")}, "member", "", true},
			{"optional password only", "optional", []string{basic(":token")}, "", "token", true},
			{"explicit empty field", "optional", []string{""}, "", "", false},
			{"unsupported scheme", "optional", []string{"Bearer example"}, "", "", false},
			{"invalid base64", "optional", []string{"Basic %"}, "", "", false},
			{"damaged padding", "optional", []string{"Basic Og="}, "", "", false},
			{"missing separator", "optional", []string{basic("member")}, "", "", false},
			{"decoded control", "optional", []string{basic("member:p\n")}, "", "", false},
			{"ambiguous fields", "optional", []string{basic("member:one"), basic("member:two")}, "", "", false},
			{"configured empty password", "local", []string{basic("member:")}, "member", "", true},
			{"open empty field", "open", []string{""}, "", "", true},
			{"open unsupported scheme", "open", []string{"Bearer example"}, "", "", true},
			{"open invalid base64", "open", []string{"Basic %"}, "", "", true},
			{"open duplicate fields", "open", []string{basic("member:one"), basic("member:two")}, "", "", true},
			{"IP limit only", "ip", []string{"Basic %"}, "", "", true},
		} {
			t.Run(entry.service+"/fields/"+tc.name, func(t *testing.T) {
				cfg := Config{LocalType: "tcp", Timeout: 2 * time.Second}
				var calls atomic.Int32
				var wantCalls int32
				switch tc.mode {
				case "required", "optional":
					api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						q := r.URL.Query()
						if r.Method != http.MethodGet || !q.Has("user") || !q.Has("pass") || q.Get("user") != tc.user || q.Get("pass") != tc.pass ||
							q.Get("service") != "http" || q.Get("sps") != entry.sps || q.Get("target") != origin.URL+"/probe" {
							t.Error("auth API received the wrong identity, service or target")
						}
						w.WriteHeader(http.StatusNoContent)
					}))
					t.Cleanup(api.Close)
					cfg.AuthURL, cfg.AuthNoUser = api.URL, tc.mode == "optional"
					if tc.allow {
						wantCalls = 1
					}
				case "local":
					cfg.AuthPairs = []string{"member:"}
				case "ip":
					cfg.IPLimitFile = ipLimitFile(t, "")
				}
				address, _ := startAuthTestProxy(t, entry.service, cfg)
				before := served.Load()
				status, wantOrigin := http.StatusProxyAuthRequired, int32(0)
				if tc.allow {
					status, wantOrigin = http.StatusOK, 1
				}
				checkHTTPBasicExchange(t, address, http.MethodGet, origin.URL, tc.fields, status, reply)
				if apiCalls, originCalls := calls.Load(), served.Load()-before; apiCalls != wantCalls || originCalls != wantOrigin {
					t.Errorf("API calls %d, origin requests %d, want %d and %d", apiCalls, originCalls, wantCalls, wantOrigin)
				}
			})
		}

		for _, wire := range []string{http.MethodGet, http.MethodConnect, "h2c"} {
			t.Run(entry.service+"/deadline/"+wire, func(t *testing.T) {
				localType, wantTarget := "tcp", origin.Listener.Addr().String()
				if wire == http.MethodGet {
					wantTarget = origin.URL + "/probe"
				}
				if wire == "h2c" {
					localType = "h2c"
				}
				var calls atomic.Int32
				timeoutCanceled := make(chan struct{}, 1)
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					q := r.URL.Query()
					if q.Get("user") != "member" || q.Get("service") != "http" || q.Get("sps") != entry.sps || q.Get("target") != wantTarget {
						t.Error("slow HTTP decision received the wrong identity, service or target")
					}
					pass := q.Get("pass")
					if pass == "timeout" {
						select {
						case <-r.Context().Done():
							select {
							case timeoutCanceled <- struct{}{}:
							default:
							}
						case <-t.Context().Done():
						}
						return
					}
					// The proxy has consumed the headers and set the original deadline
					// before this handler starts. Both decisions fit the API's 3 seconds.
					select {
					case <-time.After(2 * handshake):
					case <-r.Context().Done():
						t.Error("auth API expired before returning its decision")
						return
					}
					switch pass {
					case "allow":
						w.WriteHeader(http.StatusNoContent)
					case "deny":
						w.WriteHeader(http.StatusForbidden)
					default:
						t.Error("slow HTTP decision received an unexpected password")
						w.WriteHeader(http.StatusBadRequest)
					}
				}))
				t.Cleanup(api.Close)
				address, _ := startAuthTestProxy(t, entry.service, Config{LocalType: localType, AuthURL: api.URL, Timeout: handshake})
				cases := []struct {
					pass        string
					status      int
					originCalls int32
				}{{"allow", http.StatusOK, 1}, {"deny", http.StatusProxyAuthRequired, 0}, {"timeout", http.StatusProxyAuthRequired, 0}}
				for _, tc := range cases {
					if tc.pass == "timeout" && wire != "h2c" {
						continue
					}
					t.Run(tc.pass, func(t *testing.T) {
						beforeAPI, beforeOrigin := calls.Load(), served.Load()
						checkHTTPBasicExchange(t, address, wire, origin.URL, []string{basic("member:" + tc.pass)}, tc.status, reply)
						if apiCalls, originCalls := calls.Load()-beforeAPI, served.Load()-beforeOrigin; apiCalls != 1 || originCalls != tc.originCalls {
							t.Errorf("API calls %d, origin requests %d, want 1 and %d", apiCalls, originCalls, tc.originCalls)
						}
						if tc.pass == "timeout" {
							select {
							case <-timeoutCanceled:
							case <-time.After(time.Second):
								t.Error("client received a reply while the auth API request was still active")
							}
						}
					})
				}
			})
		}
	}

	for _, tc := range []struct {
		name, source, field, wantPair string
		status                        int
	}{
		{"explicit empty pair", "client", basic(":"), ":", http.StatusOK},
		{"invalid client field", "client", "Basic %", "", http.StatusProxyAuthRequired},
		{"parent URL credentials", "url", "Basic %", "upper:per-url", http.StatusOK},
		{"global parent credentials", "global", "Basic %", "upper:global", http.StatusOK},
		{"IP-selected parent", "ip", "Basic %", "", http.StatusOK},
	} {
		t.Run("sps/parent/"+tc.name, func(t *testing.T) {
			var calls atomic.Int32
			var wantFields []string
			if tc.wantPair != "" {
				wantFields = []string{basic(tc.wantPair)}
			}
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.RequestURI != origin.URL+"/probe" || !slices.Equal(r.Header.Values("Proxy-Authorization"), wantFields) {
					t.Error("parent received the wrong target or proxy authorization")
				}
				_, _ = io.WriteString(w, "parent response")
			}))
			t.Cleanup(parent.Close)
			cfg := Config{ParentAddrs: []string{parent.URL}, LBRetryTime: time.Hour}
			switch tc.source {
			case "url":
				ep := &url.URL{Scheme: "http", Host: parent.Listener.Addr().String(), User: url.UserPassword("upper", "per-url")}
				cfg.ParentAddrs[0] = ep.String()
			case "global":
				cfg.ParentAuth = "upper:global"
			case "ip":
				cfg.ParentAddrs[0] = origin.URL // The unused static parent would consume client credentials.
				cfg.IPLimitFile = ipLimitFile(t, parent.URL)
			}
			_, address := startSPSTestService(t, cfg)
			before := served.Load()
			checkHTTPBasicExchange(t, address, http.MethodGet, origin.URL, []string{tc.field}, tc.status, "parent response")
			var wantCalls int32
			if tc.status == http.StatusOK {
				wantCalls = 1
			}
			if calls.Load() != wantCalls || served.Load() != before {
				t.Errorf("parent requests %d, origin requests %d, want %d and 0", calls.Load(), served.Load()-before, wantCalls)
			}
		})
	}

	t.Run("sps/SOCKS over h2c carrier", func(t *testing.T) {
		var calls atomic.Int32
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			q := r.URL.Query()
			if q.Get("service") != "socks" || q.Get("sps") != "1" || q.Get("user") != "member" || q.Get("pass") != "allow" {
				t.Error("carrier did not deliver the SOCKS credentials to the API")
			}
			select {
			case <-time.After(2 * handshake):
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
				t.Error("SOCKS auth API expired before returning its decision")
			}
		}))
		t.Cleanup(api.Close)
		address, _ := startAuthTestProxy(t, "sps", Config{LocalType: "h2c", AuthURL: api.URL, Timeout: handshake})
		echo := startTestEcho(t)
		dialer, err := transport.NewDialer(transport.Options{Type: "h2c", Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialer.Dial(t.Context(), address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		cascadeGreet(t, conn, "member:allow")
		cascadeCommand(t, conn, 1, echo)
		if _, err := io.WriteString(conn, "ping"); err != nil {
			t.Fatal(err)
		}
		if got := string(spsReadExactly(t, conn, 4)); got != "ping" || calls.Load() != 1 {
			t.Fatalf("origin echo %q, API calls %d", got, calls.Load())
		}
	})
}

func startAuthTestProxy(t *testing.T, service string, cfg Config) (string, func()) {
	t.Helper()
	address := freeTCPAddr(t)
	cfg.LocalAddrs = []string{address}
	var proxy interface {
		Start(context.Context) error
		Stop()
	}
	var err error
	switch service {
	case "sps":
		proxy, err = New(cfg)
	case "http":
		proxy, err = httpservice.New(httpservice.Config{
			LocalAddrs: cfg.LocalAddrs, LocalType: cfg.LocalType, Timeout: cfg.Timeout,
			AuthURL: cfg.AuthURL, AuthNoUser: cfg.AuthNoUser, AuthPairs: cfg.AuthPairs, IPLimitFile: cfg.IPLimitFile,
			AuthCache: cfg.AuthCache, AuthFailCache: cfg.AuthFailCache,
		})
	case "socks":
		proxy, err = socks5.New(socks5.Config{
			LocalAddrs: cfg.LocalAddrs, LocalType: cfg.LocalType, Timeout: cfg.Timeout,
			LocalCompress: cfg.LocalCompress, LocalEncryptKey: cfg.LocalEncryptKey, UDPEnabled: cfg.UDPEnabled,
			AuthURL: cfg.AuthURL, AuthCache: cfg.AuthCache, AuthFailCache: cfg.AuthFailCache,
		})
	default:
		t.Fatalf("unknown service %q", service)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Stop)
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return address, proxy.Stop
}

func checkHTTPBasicExchange(t *testing.T, address, wire, target string, fields []string, wantStatus int, wantBody string) {
	t.Helper()
	conn := cascadeDial(t, address)
	method, requestURL := http.MethodConnect, target
	if wire == http.MethodGet {
		method, requestURL = http.MethodGet, target+"/probe"
	}
	var upload *io.PipeWriter
	var body io.Reader
	if wire == "h2c" && wantStatus == http.StatusOK {
		var r *io.PipeReader
		r, upload = io.Pipe()
		defer r.Close()
		defer upload.Close()
		body = r
	}
	req, err := http.NewRequestWithContext(t.Context(), method, requestURL, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range fields {
		req.Header.Add("Proxy-Authorization", field)
	}
	var resp *http.Response
	var downstream *bufio.Reader
	if wire == "h2c" {
		cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		resp, err = cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("HTTP/2 CONNECT response: %v", err)
		}
		downstream = bufio.NewReader(resp.Body)
	} else {
		write := req.WriteProxy
		if method == http.MethodConnect {
			write = req.Write
		}
		if err := write(conn); err != nil {
			t.Fatal(err)
		}
		downstream = bufio.NewReader(conn)
		resp, err = http.ReadResponse(downstream, req)
		if err != nil {
			t.Fatalf("HTTP/1 %s response: %v", method, err)
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus || (wire == "h2c") != (resp.ProtoMajor == 2) {
		t.Errorf("proxy returned %s %d, want %s status %d", resp.Proto, resp.StatusCode, wire, wantStatus)
		return
	}
	if wantStatus == http.StatusProxyAuthRequired {
		challenges := resp.Header.Values("Proxy-Authenticate")
		if len(challenges) != 1 || challenges[0] != `Basic realm="proxy"` {
			t.Error("407 response did not contain the Basic challenge")
		}
		wantBody = ""
	} else if method == http.MethodConnect {
		var tunnel io.Writer = conn
		if upload != nil {
			tunnel = upload
		}
		if _, err := fmt.Fprintf(tunnel, "GET /probe HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", req.Host); err != nil {
			t.Fatal(err)
		}
		if upload != nil {
			if err := upload.Close(); err != nil {
				t.Fatal(err)
			}
		}
		resp, err = http.ReadResponse(downstream, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("origin response through CONNECT: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tunneled origin status %d", resp.StatusCode)
		}
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(wantBody)+1)))
	if err != nil || string(got) != wantBody {
		t.Errorf("response body %q, error %v, want %q", got, err, wantBody)
	}
}
