package sps

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	httpservice "goproxy/services/http"
	"goproxy/services/socks5"
)

func TestAPIParentTakesPrecedenceOverOutgoing(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.EscapedPath())
	}))
	defer origin.Close()
	for _, mode := range []string{"http", "socks", "sps"} {
		t.Run(mode, func(t *testing.T) {
			var parentRequests atomic.Int32
			parentAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				parentRequests.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(parentAPI.Close)
			_, parent := startSPSTestService(t, Config{AuthURL: parentAPI.URL, AuthNoUser: true})
			scheme := "http"
			if mode == "socks" {
				scheme = "socks5"
			}
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("upstream", scheme+"://"+parent)
				// This direct IPv6 source cannot connect to the IPv4 parent.
				w.Header().Set("outgoing", "::1")
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)
			entry := freeTCPAddr(t)
			var service interface {
				Start(context.Context) error
				Stop()
			}
			var err error
			switch mode {
			case "http":
				service, err = httpservice.New(httpservice.Config{LocalAddrs: []string{entry}, LocalType: "tcp", AuthURL: api.URL, AuthNoUser: true})
			case "socks":
				service, err = socks5.New(socks5.Config{LocalAddrs: []string{entry}, LocalType: "tcp", AuthURL: api.URL, AuthNoUser: true})
			case "sps":
				service, err = New(Config{LocalAddrs: []string{entry}, LocalType: "tcp", AuthURL: api.URL, AuthNoUser: true})
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(service.Stop)
			if err := service.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: entry})}
			t.Cleanup(tr.CloseIdleConnections)
			client := http.Client{Transport: tr, Timeout: 4 * time.Second}
			resp, err := client.Get(origin.URL + "/via-" + mode)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "/via-"+mode || parentRequests.Load() == 0 {
				t.Fatalf("origin status %d, body %q, parent requests %d, read error %v", resp.StatusCode, body, parentRequests.Load(), err)
			}
		})
	}
}
