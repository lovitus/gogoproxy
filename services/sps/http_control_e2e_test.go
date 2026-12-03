package sps

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	httpservice "goproxy/services/http"
	"goproxy/utils"
)

func TestControlRevokesStalledHTTPResponse(t *testing.T) {
	for _, service := range []string{"http", "sps"} {
		t.Run(service, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			prefix := bytes.Repeat([]byte("x"), 8192)
			originClosed, finishObserver := make(chan struct{}), make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/held", "/observe":
					w.Header().Set("Content-Length", strconv.Itoa(len(prefix)+1))
					_, _ = w.Write(prefix)
					if err := http.NewResponseController(w).Flush(); err != nil {
						return
					}
					if r.URL.Path == "/held" {
						select {
						case <-r.Context().Done():
							close(originClosed)
						case <-ctx.Done():
						}
						return
					}
					select {
					case <-finishObserver:
						_, _ = io.WriteString(w, "!")
					case <-r.Context().Done():
					case <-ctx.Done():
					}
				case "/next":
					_, _ = io.WriteString(w, "new request reached origin")
				default:
					http.NotFound(w, r)
				}
			}))
			defer origin.Close()

			var ready, sent atomic.Bool
			retired := make(chan struct{})
			markRetired := sync.OnceFunc(func() { close(retired) })
			control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var reported []utils.ControlConn
				if err := json.Unmarshal([]byte(r.FormValue("conns")), &reported); err != nil {
					t.Error(err)
					return
				}
				var member string
				var observer bool
				for _, conn := range reported {
					switch conn.User {
					case "member":
						member = conn.ID
					case "observer":
						observer = true
					}
				}
				var ids []string
				if observer && ready.Load() {
					if member != "" && sent.CompareAndSwap(false, true) {
						ids = []string{member}
					} else if member == "" && sent.Load() {
						markRetired()
					}
				}
				_ = json.NewEncoder(w).Encode(map[string][]string{"conns": ids})
			}))
			defer control.Close()

			entry := freeTCPAddr(t)
			pairs := []string{"member:fixture:1", "observer:fixture:1"}
			var svc interface {
				Start(context.Context) error
				Stop()
			}
			var err error
			if service == "http" {
				svc, err = httpservice.New(httpservice.Config{LocalType: "tcp", LocalAddrs: []string{entry},
					AuthPairs: pairs, ControlURL: control.URL, ControlSleep: 20 * time.Millisecond})
			} else {
				svc, err = New(Config{LocalType: "tcp", LocalAddrs: []string{entry},
					AuthPairs: pairs, ControlURL: control.URL, ControlSleep: 20 * time.Millisecond})
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer func() { cancel(); svc.Stop() }()
			transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: entry}), DisableKeepAlives: true}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}
			request := func(user, path string, want int) *http.Response {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":fixture")))
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = resp.Body.Close() })
				if resp.StatusCode != want {
					t.Fatalf("%s %s returned %d, want %d", user, path, resp.StatusCode, want)
				}
				return resp
			}
			held := request("member", "/held", http.StatusOK)
			observer := request("observer", "/observe", http.StatusOK)
			for _, resp := range []*http.Response{held, observer} {
				got := make([]byte, len(prefix))
				if _, err := io.ReadFull(resp.Body, got); err != nil || !bytes.Equal(got, prefix) {
					t.Fatalf("incomplete initial origin response: %v", err)
				}
			}
			request("member", "/next", http.StatusTooManyRequests)
			ready.Store(true)
			select {
			case <-originClosed:
			case <-ctx.Done():
				t.Fatalf("stalled origin remained connected after control decision (sent=%t)", sent.Load())
			}
			if body, err := io.ReadAll(held.Body); len(body) != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("revoked HTTP body returned %d remaining bytes, error %v", len(body), err)
			}
			select {
			case <-retired:
			case <-ctx.Done():
				t.Fatal("control callback did not show just the surviving user")
			}
			next := request("member", "/next", http.StatusOK)
			if body, err := io.ReadAll(next.Body); err != nil || string(body) != "new request reached origin" {
				t.Fatalf("new request failed to deliver the origin response: %v", err)
			}
			close(finishObserver)
			if tail, err := io.ReadAll(observer.Body); err != nil || string(tail) != "!" {
				t.Fatalf("control decision interrupted the other user: %v", err)
			}
		})
	}
}
