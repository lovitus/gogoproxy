package http

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPParentForwardsRequestAndAuthenticationChallenge(t *testing.T) {
	const authority = "origin.example.test:8080"
	localAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("local:client-fixture"))
	parentAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("parent:parent-fixture"))
	var ipv6Connects atomic.Int32
	parent := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.Method == nethttp.MethodConnect {
			if r.Host == "[2001:db8::7]:80" && r.Header.Get("Proxy-Authorization") == parentAuth {
				ipv6Connects.Add(1)
			}
			w.WriteHeader(nethttp.StatusMethodNotAllowed)
			return
		}
		if r.Host != authority || r.Header.Get("Proxy-Authorization") != parentAuth ||
			r.Header.Get("X-Local-Hop") != "" || r.Header.Get("Authorization") != "Bearer origin-fixture" {
			t.Error("parent received the wrong authority or credentials")
		}
		switch r.RequestURI {
		case "http://" + authority + "/a%2Fb?q=a%2Bb":
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "data" || r.Method != nethttp.MethodPost {
				t.Error("parent did not receive the POST body")
			}
			w.WriteHeader(nethttp.StatusCreated)
			_, _ = io.WriteString(w, "received")
		case "http://" + authority + "/challenge":
			w.Header().Add("Proxy-Authenticate", `Basic realm="parent-fixture"`)
			w.WriteHeader(nethttp.StatusProxyAuthRequired)
			_, _ = io.WriteString(w, "challenge")
		default:
			t.Errorf("unexpected request target %q", r.RequestURI)
			w.WriteHeader(nethttp.StatusBadRequest)
		}
	}))
	defer parent.Close()
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentAddrs: []string{parent.URL},
		AuthPairs: []string{"local:client-fixture"}, ParentAuth: "parent:parent-fixture", Always: true, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, host, uri, body string
		status                  int
		reply, challenge        string
	}{
		{"POST", authority, "/a%2Fb?q=a%2Bb", "data", 201, "received", ""},
		{"GET", authority, "http://" + authority + "/challenge", "", 407, "challenge", `Basic realm="parent-fixture"`},
		{"GET", "2001:db8::7", "/view", "", 502, "", ""},
	} {
		t.Run(tc.method+" "+tc.host, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", svc.listeners[0].Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			_, err = fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n"+
				"Connection: X-Local-Hop\r\nX-Local-Hop: private\r\nAuthorization: Bearer origin-fixture\r\nContent-Length: %d\r\n\r\n%s",
				tc.method, tc.uri, tc.host, localAuth, len(tc.body), tc.body)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := nethttp.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			reply, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.status || string(reply) != tc.reply || resp.Header.Get("Proxy-Authenticate") != tc.challenge {
				t.Fatalf("parent response status %d, body %q, error %v", resp.StatusCode, reply, err)
			}
		})
	}
	if got := ipv6Connects.Load(); got != 1 {
		t.Errorf("parent received %d CONNECTs for the normalized IPv6 target, want 1", got)
	}
}

func TestAbsoluteHTTPSVerifiesOriginBeforeForwarding(t *testing.T) {
	var handshakes, requests atomic.Int32
	origin := httptest.NewUnstartedServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		requests.Add(1)
		w.WriteHeader(nethttp.StatusNoContent)
	}))
	origin.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}}
	origin.StartTLS()
	defer origin.Close()
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", svc.listeners[0].Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET %s/item HTTP/1.1\r\nHost: %s\r\n\r\n", origin.URL, strings.TrimPrefix(origin.URL, "https://")); err != nil {
		t.Fatal(err)
	}
	resp, err := nethttp.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != nethttp.StatusBadGateway || handshakes.Load() != 1 || requests.Load() != 0 {
		t.Fatalf("status %d, TLS handshakes %d, HTTPS requests %d", resp.StatusCode, handshakes.Load(), requests.Load())
	}
}

func TestForwardProxyAuthCacheAcrossConnections(t *testing.T) {
	var decisions, parentCalls atomic.Int32
	origin := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.WriteHeader(nethttp.StatusNoContent)
	}))
	defer origin.Close()
	parent := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		parentCalls.Add(1)
		w.WriteHeader(nethttp.StatusBadGateway)
	}))
	defer parent.Close()
	api := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		decisions.Add(1)
		q := r.URL.Query()
		host, port, err := net.SplitHostPort(q.Get("client_addr"))
		if err != nil || host != "127.0.0.1" || port == "" {
			t.Error("auth callback did not receive the full client address")
		}
		if q.Get("pass") != "permitted" {
			w.WriteHeader(nethttp.StatusForbidden)
			return
		}
		if q.Get("target") == origin.URL+"/unavailable-route" {
			w.Header().Set("upstream", "; ;")
		}
		w.WriteHeader(nethttp.StatusNoContent)
	}))
	defer api.Close()
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, AuthURL: api.URL,
		AuthCache: time.Minute, AuthFailCache: time.Minute, Intelligent: "direct", ParentAddrs: []string{parent.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, password string
		status         int
		decisions      int32
	}{
		{"/cached", "permitted", 204, 1},
		{"/cached", "permitted", 204, 1},
		{"/cached", "denied", 407, 2},
		{"/cached", "denied", 407, 2},
		{"/other", "permitted", 204, 3},
		{"/unavailable-route", "permitted", 502, 4},
	} {
		c, err := net.DialTimeout("tcp", svc.listeners[0].Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		token := base64.StdEncoding.EncodeToString([]byte("account:" + tc.password))
		_, err = fmt.Fprintf(c, "GET %s%s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n",
			origin.URL, tc.path, origin.Listener.Addr(), token)
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		resp, err := nethttp.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status || decisions.Load() != tc.decisions || parentCalls.Load() != 0 {
			t.Errorf("%s: status %d, auth decisions %d, fallback requests %d", tc.path, resp.StatusCode, decisions.Load(), parentCalls.Load())
		}
	}
}

func TestForwardRequestClosesKeepAliveOrigin(t *testing.T) {
	requestClose := make(chan bool, 1)
	origin := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		requestClose <- r.Close
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, LocalType: "tcp", Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	conn, err := net.Dial("tcp", svc.listeners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "GET %s/test HTTP/1.1\r\nHost: %s\r\n\r\n", origin.URL, origin.Listener.Addr()); err != nil {
		t.Fatal(err)
	}
	resp, err := nethttp.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	if !<-requestClose {
		t.Fatal("origin request did not request connection close")
	}
}

func TestForwardHTTPDuringUpload(t *testing.T) {
	for _, scenario := range []string{"early-final", "streaming-success", "upgrade", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			end := time.Now().Add(5 * time.Second)
			origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			_ = origin.SetDeadline(end)
			svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := svc.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer svc.Stop()
			client, err := net.DialTimeout("tcp", svc.listeners[0].Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(end)
			upgrade := ""
			if scenario == "upgrade" {
				upgrade = "Connection: Upgrade\r\nUpgrade: testproto\r\n"
			}
			if _, err := fmt.Fprintf(client, "POST http://%s/stream HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\n%s\r\n", origin.Addr(), origin.Addr(), upgrade); err != nil {
				t.Fatal(err)
			}
			peer, err := origin.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			_ = peer.SetDeadline(end)
			up := bufio.NewReader(peer)
			req, err := nethttp.ReadRequest(up)
			if err != nil || req.ContentLength != 4 {
				t.Fatalf("upstream request %v, err %v", req, err)
			}
			down := bufio.NewReader(client)
			switch scenario {
			case "early-final":
				_, err = io.WriteString(peer, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 413 Content Too Large\r\nConnection: close, X-Hop\r\nX-Hop: internal\r\nTransfer-Encoding: chunked\r\nTrailer: X-End, X-Hop\r\n\r\n4\r\nfull\r\n0\r\nX-End: done\r\nX-Hop: internal\r\n\r\n")
				if err != nil {
					t.Fatal(err)
				}
				for _, code := range []int{103, 413} {
					resp, err := nethttp.ReadResponse(down, req)
					if err != nil || resp.StatusCode != code {
						t.Fatalf("wanted HTTP %d, got %v, err %v", code, resp, err)
					}
					if code == 413 {
						data, err := io.ReadAll(resp.Body)
						if err != nil || string(data) != "full" || resp.Header.Get("X-Hop") != "" || resp.Trailer.Get("X-Hop") != "" || resp.Trailer.Get("X-End") != "done" {
							t.Fatalf("body %q, headers %v, trailers %v, err %v", data, resp.Header, resp.Trailer, err)
						}
					}
					_ = resp.Body.Close()
				}
			case "streaming-success":
				if _, err := io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				resp, err := nethttp.ReadResponse(down, req)
				if err != nil || resp.StatusCode != nethttp.StatusOK {
					t.Fatalf("early success = %v, err %v", resp, err)
				}
				if _, err := io.WriteString(client, "data"); err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(req.Body)
				if err != nil || string(body) != "data" {
					t.Fatalf("origin received %q of the upload, err %v", body, err)
				}
				if _, err := peer.Write(body); err != nil {
					t.Fatal(err)
				}
				echo, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || string(echo) != "data" {
					t.Fatalf("client received %q in the response, err %v", echo, err)
				}
			case "upgrade":
				_, err = io.WriteString(peer, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: testproto\r\n\r\nready")
				if err != nil {
					t.Fatal(err)
				}
				resp, err := nethttp.ReadResponse(down, req)
				if err != nil || resp.StatusCode != 101 {
					t.Fatalf("upgrade response %v, err %v", resp, err)
				}
				greeting := make([]byte, 5)
				if _, err := io.ReadFull(down, greeting); err != nil || string(greeting) != "ready" {
					t.Fatalf("first protocol bytes %q, err %v", greeting, err)
				}
				if _, err := io.WriteString(client, "bodyhello"); err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(req.Body)
				if err != nil || string(body) != "body" {
					t.Fatalf("HTTP body %q, err %v", body, err)
				}
				if _, err := io.ReadFull(up, greeting); err != nil || string(greeting) != "hello" {
					t.Fatalf("upgraded bytes %q, err %v", greeting, err)
				}
				if err := peer.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
			}
			if rest, err := io.ReadAll(down); err != nil || len(rest) != 0 {
				t.Fatalf("downstream did not finish cleanly: %q, %v", rest, err)
			}
		})
	}
}

func TestCONNECTWithInformationalParentAndIPv6DefaultPort(t *testing.T) {
	parent, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	end := time.Now().Add(5 * time.Second)
	_ = parent.SetDeadline(end)
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentAddrs: []string{parent.Addr().String()}, Always: true, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	client, err := net.DialTimeout("tcp", svc.listeners[0].Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(end)
	if _, err := io.WriteString(client, "CONNECT [::1] HTTP/1.1\r\nHost: [::1]\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// A balancer may also open short-lived TCP health checks.
	for {
		peer, err := parent.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		_ = peer.SetDeadline(end)
		req, err := nethttp.ReadRequest(bufio.NewReader(peer))
		if err == io.EOF {
			peer.Close()
			continue
		}
		defer peer.Close()
		if err != nil || req.Method != "CONNECT" || req.Host != "[::1]:443" {
			t.Fatalf("parent request %v, err %v", req, err)
		}
		if _, err := io.WriteString(peer, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 Connected\r\n\r\nwelcome"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(client)
		resp, err := nethttp.ReadResponse(br, req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("client response %v, err %v", resp, err)
		}
		p := make([]byte, len("welcome"))
		if _, err := io.ReadFull(br, p); err != nil || string(p) != "welcome" {
			t.Fatalf("tunnel prefix %q, err %v", p, err)
		}
		return
	}
}

func TestHTTPProxyHostHeaderControl(t *testing.T) {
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
			peer := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
				seen <- append([]string(nil), r.Header.Values("Proxy-Host")...)
				w.WriteHeader(nethttp.StatusOK)
				_, _ = io.WriteString(w, "ok")
			}))
			defer peer.Close()

			cfg := Config{
				LocalAddrs:       []string{"127.0.0.1:0"},
				Timeout:          3 * time.Second,
				DisableProxyHost: tc.disableProxyHost,
			}
			host := peer.Listener.Addr().String()
			if tc.useParent {
				cfg.ParentAddrs = []string{peer.URL}
				cfg.Always = true
				host = authority
			}
			svc, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Stop()
			if err := svc.Start(t.Context()); err != nil {
				t.Fatal(err)
			}

			conn, err := net.DialTimeout("tcp", svc.listeners[0].Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			if _, err := fmt.Fprintf(conn, "GET http://%s/check HTTP/1.1\r\nHost: %s\r\nProxy-Host: spoof.test\r\n\r\n", host, host); err != nil {
				t.Fatal(err)
			}
			resp, err := nethttp.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != nethttp.StatusOK {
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
