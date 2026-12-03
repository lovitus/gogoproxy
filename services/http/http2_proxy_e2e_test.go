package http_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
	httpproxy "goproxy/services/http"
	"goproxy/services/sps"
)

func TestHTTP2ProxyConnectAtOrigin(t *testing.T) {
	for _, service := range []string{"http", "sps"} {
		t.Run(service, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			_ = origin.SetDeadline(deadline)
			entryGuard, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			entry := entryGuard.Addr().String()
			entryGuard.Close()
			credentials := "fixture:" + rand.Text()
			auth := []string{credentials}
			const stop = "str://blocked.example.test"
			var proxy interface {
				Start(context.Context) error
				Stop()
			}
			if service == "http" {
				proxy, err = httpproxy.New(httpproxy.Config{LocalAddrs: []string{entry}, LocalType: "h2c", AuthPairs: auth, StopFile: stop})
			} else {
				proxy, err = sps.New(sps.Config{LocalAddrs: []string{entry}, LocalType: "h2c", AuthPairs: auth, StopFile: stop})
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := proxy.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer proxy.Stop()
			raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", entry)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(deadline)
			cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(raw)
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			connect := func(target, login string, body io.Reader) *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://"+target, body)
				if err != nil {
					t.Fatal(err)
				}
				if login != "" {
					req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(login)))
				}
				resp, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			target := origin.Addr().String()
			closed, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			unavailable := closed.Addr().String()
			closed.Close()
			for _, tc := range []struct {
				target, login string
				status        int
			}{
				{target, "", http.StatusProxyAuthRequired},
				{target, "fixture:incorrect", http.StatusProxyAuthRequired},
				{"blocked.example.test:443", credentials, http.StatusForbidden},
				{unavailable, credentials, http.StatusBadGateway},
			} {
				resp := connect(tc.target, tc.login, nil)
				resp.Body.Close()
				if resp.ProtoMajor != 2 || resp.StatusCode != tc.status {
					t.Fatalf("CONNECT %s returned %s %d, want HTTP/2 %d", tc.target, resp.Proto, resp.StatusCode, tc.status)
				}
				if tc.status == http.StatusProxyAuthRequired && resp.Header.Get("Proxy-Authenticate") != `Basic realm="proxy"` {
					t.Fatal("missing proxy authentication challenge")
				}
			}
			body, upload := io.Pipe()
			defer upload.Close()
			resp := connect(target, credentials, body)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("authorized CONNECT returned %d", resp.StatusCode)
			}
			request, reply := rand.Text(), rand.Text()
			if _, err := io.WriteString(upload, request); err != nil {
				t.Fatal(err)
			}
			upload.Close()
			backend, err := origin.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			_ = backend.SetDeadline(deadline)
			got, err := io.ReadAll(io.LimitReader(backend, int64(len(request)+1)))
			if err != nil || string(got) != request {
				t.Fatalf("origin did not receive the full upload and EOF: %v (%d bytes)", err, len(got))
			}
			if _, err := io.WriteString(backend, reply); err != nil {
				t.Fatal(err)
			}
			backend.Close()
			got, err = io.ReadAll(io.LimitReader(resp.Body, int64(len(reply)+1)))
			if err != nil || string(got) != reply {
				t.Fatalf("downstream reply after upload EOF: %v (%d bytes)", err, len(got))
			}
		})
	}
}
