package sps

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"goproxy/transport"
	"goproxy/utils"
)

// Hold one authorization and approve the other valid requests with HTTP 204.
type heldAuthCallback struct {
	url      string
	calls    atomic.Int32
	started  chan struct{}
	canceled chan struct{}
}

func holdAuthCallback(t *testing.T, service, protocol, target string, holdAt int32) *heldAuthCallback {
	t.Helper()
	f := &heldAuthCallback{started: make(chan struct{}), canceled: make(chan struct{})}
	spsFlag := "0"
	if service == "sps" {
		spsFlag = "1"
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		user := q.Get("user")
		if r.Method != http.MethodGet || q.Get("service") != protocol || q.Get("sps") != spsFlag ||
			!q.Has("target") || q.Get("target") != target || q.Get("pass") != "p" ||
			(user != "member" && !(protocol == "http" && user == "observer")) {
			t.Error("unexpected proxy authorization request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if user == "member" && f.calls.Add(1) == holdAt {
			close(f.started)
			select {
			case <-r.Context().Done():
				close(f.canceled)
			case <-t.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(api.Close)
	f.url = api.URL
	return f
}

func (f *heldAuthCallback) waitCanceled(t *testing.T) {
	t.Helper()
	select {
	case <-f.canceled:
	case <-time.After(1500 * time.Millisecond): // Distinguish stream cancellation from the 3s API timeout.
		t.Fatal("the authorization endpoint was still waiting after cancellation")
	}
}

func TestHTTP2StreamCancelDuringProxyAuth(t *testing.T) {
	target := startTestEcho(t)
	for _, service := range []string{"http", "sps"} {
		t.Run(service, func(t *testing.T) {
			ctx, finish := context.WithTimeout(t.Context(), 10*time.Second)
			defer finish()
			api := holdAuthCallback(t, service, "http", target, 1)
			addr, _ := startAuthTestProxy(t, service, Config{
				LocalType: "h2c", AuthURL: api.url, AuthCache: time.Hour, AuthFailCache: time.Hour,
			})
			cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(cascadeDial(t, addr))
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			request := func(ctx context.Context, user string, body io.Reader) *http.Request {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://"+target, body)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":p")))
				return req
			}
			open := func(req *http.Request) io.ReadCloser {
				t.Helper()
				resp, err := cc.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { resp.Body.Close() })
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("CONNECT returned HTTP %d", resp.StatusCode)
				}
				return resp.Body
			}
			observerIn, writeObserver := io.Pipe()
			defer writeObserver.Close()
			observerOut := open(request(ctx, "observer", observerIn))

			pending, cancel := context.WithCancel(ctx)
			defer cancel()
			req := request(pending, "member", nil)
			result := make(chan error, 1)
			go func() {
				resp, err := cc.RoundTrip(req)
				if resp != nil {
					resp.Body.Close()
				}
				result <- err
			}()
			select {
			case <-api.started:
			case err := <-result:
				t.Fatalf("CONNECT returned before the API received it: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			cancel()
			api.waitCanceled(t)
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled CONNECT returned %v", err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			challenge := rand.Text()
			if _, err := io.WriteString(writeObserver, challenge); err != nil {
				t.Fatal(err)
			}
			if got := string(spsReadExactly(t, observerOut, len(challenge))); got != challenge {
				t.Fatal("the sibling stream lost its origin echo")
			}
			// The first retry must call the API. The second should reuse its 204.
			for range 2 {
				payload := rand.Text()
				body := open(request(ctx, "member", strings.NewReader(payload)))
				if got := string(spsReadExactly(t, body, len(payload))); got != payload {
					t.Fatal("retry did not reach the origin")
				}
				body.Close()
			}
			if calls := api.calls.Load(); calls != 2 {
				t.Fatalf("canceled request and two retries produced %d callbacks, want 2", calls)
			}
		})
	}
}

func TestSOCKSCancelsPendingUDPAuthorization(t *testing.T) {
	target := startTestEcho(t)
	for _, service := range []string{"socks", "sps"} {
		for _, localType := range []string{"tcp", "h2c"} {
			t.Run(service+"/"+localType, func(t *testing.T) {
				ctx, finish := context.WithTimeout(t.Context(), 10*time.Second)
				defer finish()
				api := holdAuthCallback(t, service, "socks", "", 2)
				cfg := Config{LocalType: localType, UDPEnabled: true, AuthURL: api.url, AuthCache: time.Hour, AuthFailCache: time.Hour}
				if localType == "h2c" {
					cfg.LocalCompress, cfg.LocalEncryptKey = true, rand.Text()
				}
				addr, stop := startAuthTestProxy(t, service, cfg)
				dialer, err := transport.NewDialer(transport.Options{Type: localType, Compress: cfg.LocalCompress, EncryptKey: cfg.LocalEncryptKey})
				if err != nil {
					t.Fatal(err)
				}
				dial := func() net.Conn {
					t.Helper()
					conn, err := dialer.Dial(ctx, addr)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { conn.Close() })
					deadline, _ := ctx.Deadline()
					if err := conn.SetDeadline(deadline); err != nil {
						t.Fatal(err)
					}
					return conn
				}
				control := dial()
				cascadeGreet(t, control, "member:p")
				if err := utils.WriteFull(control, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					t.Fatal(err)
				}
				select {
				case <-api.started:
				case <-ctx.Done():
					t.Fatal("UDP ASSOCIATE did not reach the second callback")
				}
				if localType == "tcp" {
					stopped := make(chan struct{})
					go func() {
						stop()
						close(stopped)
					}()
					api.waitCanceled(t)
					select {
					case <-stopped:
					case <-ctx.Done():
						t.Fatal("service shutdown did not release the control connection")
					}
					return
				}
				_ = control.Close()
				api.waitCanceled(t)
				next := dial()
				cascadeGreet(t, next, "member:p")
				cascadeCommand(t, next, 1, target)
				udpQuotaTCPEcho(t, next)
				if got := api.calls.Load(); got != 2 {
					t.Fatalf("reconnecting lost the original TCP approval: got %d callbacks", got)
				}
			})
		}
	}
}
