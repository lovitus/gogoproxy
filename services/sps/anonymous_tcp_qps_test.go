package sps

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestAnonymousTCPUserQPS(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "origin"+r.URL.Path)
	}))
	t.Cleanup(origin.Close)

	for _, entry := range []struct{ service, scheme string }{
		{"http", "http"}, {"socks", "socks5"}, {"sps", "http"}, {"sps", "socks5"},
	} {
		for _, tc := range []struct {
			name, user, field string
			wantSecond        bool
		}{
			{"anonymous_user_limit", "", "userqps", true},
			{"named_user_limit", "member", "userqps", false},
			{"anonymous_ip_limit", "", "ipqps", false},
		} {
			t.Run(entry.service+"/"+entry.scheme+"/"+tc.name, func(t *testing.T) {
				var calls atomic.Int32
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					q := r.URL.Query()
					if !q.Has("user") || q.Get("user") != tc.user || q.Get("ip") != "127.0.0.1" {
						t.Error("unexpected identity at the authentication API")
					}
					w.Header().Set(tc.field, "1")
					w.WriteHeader(http.StatusNoContent)
				}))
				t.Cleanup(api.Close)
				cfg := Config{LocalType: "tcp", AuthURL: api.URL, AuthNoUser: true, UDPEnabled: true}
				var address string
				if entry.service == "http" {
					address, _ = startAuthTestProxy(t, entry.service, cfg)
				} else {
					address = startSOCKSAuthProxy(t, entry.service, cfg)
				}
				proxy := &url.URL{Scheme: entry.scheme, Host: address}
				if tc.user != "" {
					proxy.User = url.UserPassword(tc.user, "p")
				}
				tr := origin.Client().Transport.(*http.Transport).Clone()
				tr.Proxy = http.ProxyURL(proxy)
				tr.DisableKeepAlives = true
				var connectStatus atomic.Int32
				tr.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
					connectStatus.Store(int32(resp.StatusCode))
					return nil
				}
				t.Cleanup(tr.CloseIdleConnections)
				client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
				get := func(path string) (string, error) {
					resp, err := client.Get(origin.URL + path)
					if err != nil {
						return "", err
					}
					defer resp.Body.Close()
					b, err := io.ReadAll(resp.Body)
					return string(b), err
				}
				for trial := 0; trial < 3; trial++ {
					if trial > 0 {
						time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
					}
					beforeCalls, beforeHits := calls.Load(), hits.Load()
					window := time.Now().Unix()
					first, firstErr := get("/first")
					second, secondErr := get("/second")
					if time.Now().Unix() != window {
						continue
					}
					if firstErr != nil || first != "origin/first" || calls.Load()-beforeCalls != 2 {
						t.Fatalf("first echo %q, error %v, API approvals %d", first, firstErr, calls.Load()-beforeCalls)
					}
					n := hits.Load() - beforeHits
					if tc.wantSecond {
						if secondErr != nil || second != "origin/second" || n != 2 {
							t.Fatalf("second anonymous echo %q, error %v, origin requests %d", second, secondErr, n)
						}
					} else if secondErr == nil || n != 1 || (entry.scheme == "http" && connectStatus.Load() != http.StatusTooManyRequests) {
						t.Fatalf("second tunnel error %v, HTTP CONNECT status %d, origin requests %d", secondErr, connectStatus.Load(), n)
					}
					return
				}
				t.Fatal("two TCP admissions did not finish in the same QPS window")
			})
		}
	}
}

func TestAnonymousTCPAndUDPUserQPS(t *testing.T) {
	tcpOrigin, udpOrigin := startTestEcho(t), startTestUDPEcho(t)
	one := udpQuotaHeaders{"userqps": "1"}
	for _, service := range []string{"socks", "sps"} {
		t.Run(service, func(t *testing.T) {
			for trial := 0; trial < 3; trial++ {
				open := udpQuotaClients(t, service, Config{AuthNoUser: true, Timeout: 5 * time.Second})
				if trial > 0 {
					time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
				}
				window := time.Now().Unix()
				// The TCP client has negotiated a method but has not sent CONNECT.
				tcp := open("", one)
				first := open("", one, nil)
				packet, relay := cascadeUDPAssociate(t, first)
				cascadeCommand(t, tcp, 1, tcpOrigin)
				udpQuotaTCPEcho(t, tcp)
				second := open("", nil, one)
				reply := requestSocksUDPAssociate(t, second)
				if time.Now().Unix() != window {
					continue
				}
				udpQuotaRefusal(t, second, reply)
				cascadeUDPExchange(t, packet, relay, udpOrigin, "first anonymous association")
				return
			}
			t.Fatal("could not observe both UDP admissions in one QPS window")
		})
	}
}
