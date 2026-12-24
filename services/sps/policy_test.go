package sps

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/auth"
	"goproxy/utils"
)

func TestSPSAuthPairsAndIPLimitProduceRuntimePolicy(t *testing.T) {
	ipLimit := filepath.Join(t.TempDir(), "ip-limit.txt")
	if err := os.WriteFile(ipLimit, []byte("127.0.0.1:4:2K:http://127.0.0.1:9000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		AuthPairs:   []string{"u:p:2:1K:"},
		IPLimitFile: ipLimit,
	})
	if err != nil {
		t.Fatal(err)
	}
	if svc.cfg.AuthNoUser {
		t.Fatal("credential auth should still require credentials")
	}
	result, err := auth.AuthenticateRequest(svc.authn, auth.Request{User: "u", Pass: "p", SrcIP: "127.0.0.1", SPS: true})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.UserConns != 2 || result.UserRate != 1024 ||
		result.IPConns != 0 || result.IPRate != 2048 || result.Upstream != "http://127.0.0.1:9000" {
		t.Fatalf("unexpected policy: %+v", result)
	}
}

func TestSPSNoUserSharesUserTotalRate(t *testing.T) {
	svc := &Service{byteRate: utils.NewKeyedByteRateLimiter()}
	policy := auth.Result{UserTotalRate: 1024}
	a, releaseA := svc.acquireTotalLimiter("", "127.0.0.1:1", "127.0.0.1:8080", policy)
	defer releaseA()
	b, releaseB := svc.acquireTotalLimiter("", "127.0.0.2:2", "127.0.0.1:8080", policy)
	defer releaseB()
	if a == nil || a != b {
		t.Fatal("empty usernames did not share userTotalRate")
	}
}

func TestSPSIPLimitCanRunWithoutCredentialAuth(t *testing.T) {
	ipLimit := filepath.Join(t.TempDir(), "ip-limit.txt")
	if err := os.WriteFile(ipLimit, []byte("127.0.0.1:1:512:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{IPLimitFile: ipLimit})
	if err != nil {
		t.Fatal(err)
	}
	if !svc.cfg.AuthNoUser {
		t.Fatal("ip-limit without credential auth should not force proxy auth")
	}
	result, err := auth.AuthenticateRequest(svc.authn, auth.Request{SrcIP: "127.0.0.1", SPS: true})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.IPConns != 1 || result.IPRate != 512 {
		t.Fatalf("unexpected policy: %+v", result)
	}
}

func TestSPSEmptyDynamicUpstream(t *testing.T) {
	const emptyList = "; ;"
	t.Run("TCP never falls back to the pool", func(t *testing.T) {
		var contacted atomic.Int32
		peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			contacted.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(peer.Close)
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("upstream", emptyList)
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(api.Close)
		_, addr := startSPSTestService(t, Config{ParentAddrs: []string{peer.URL}, AuthURL: api.URL, AuthNoUser: true})
		conn := cascadeDial(t, addr)
		if _, err := fmt.Fprintf(conn, "GET %s/info HTTP/1.1\r\nHost: %s\r\n\r\n", peer.URL, peer.Listener.Addr()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || contacted.Load() != 0 {
			t.Fatalf("status %d, requests received by peer %d", resp.StatusCode, contacted.Load())
		}
	})
	t.Run("UDP direct requires an absent route", func(t *testing.T) {
		svc, addr := startSPSTestService(t, Config{UDPEnabled: true})
		target := startTestUDPEcho(t)
		for _, route := range []string{"", emptyList} {
			from, data, err := svc.exchangeUDPPacket(t.Context(), target, []byte("echo"), addr, addr, auth.Result{Upstream: route}, proxyCredentials{})
			if route == "" {
				if err != nil || from != target || string(data) != "echo" {
					t.Fatalf("direct UDP reply from %q: %q, %v", from, data, err)
				}
			} else if err == nil || from != "" || len(data) != 0 {
				t.Fatalf("empty explicit route returned a datagram from %q: %q, %v", from, data, err)
			}
		}
	})
}

func TestSPSRejectsInvalidStaticAuthPolicy(t *testing.T) {
	if _, err := New(Config{AuthPairs: []string{"u:p:not-a-number"}}); err == nil {
		t.Fatal("expected invalid auth pair to fail")
	}
}

func TestSPSHTTPAuthRequestUsesHTTPServiceWithSPSFlag(t *testing.T) {
	var calls int32
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		q := r.URL.Query()
		if got := q.Get("service"); got != "http" {
			t.Errorf("service = %q, want http", got)
		}
		if got := q.Get("sps"); got != "1" {
			t.Errorf("sps = %q, want 1", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer authServer.Close()

	target := startTestEcho(t)
	svc, err := New(Config{
		LocalAddrs: []string{"127.0.0.1:0"},
		LocalType:  "tcp",
		AuthURL:    authServer.URL,
		AuthNoUser: true,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if len(svc.lners) != 1 {
		t.Fatalf("listeners = %d, want 1", len(svc.lners))
	}
	conn, err := net.DialTimeout("tcp", svc.lners[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("auth calls = %d, want 1", got)
	}
}

func TestSPSCombinesAuthFileAndAuthPairs(t *testing.T) {
	authFile := filepath.Join(t.TempDir(), "auth-file")
	if err := os.WriteFile(authFile, []byte("alice:filepass:2:1K:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		AuthFile:  authFile,
		AuthPairs: []string{"alice:clipass:9:9K:", "cliuser:cpass:4:2K:"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	res, err := auth.AuthenticateRequest(svc.authn, auth.Request{User: "alice", Pass: "filepass", SrcIP: "127.0.0.1", SPS: true})
	if err != nil || !res.OK || res.UserConns != 2 || res.UserRate != 1024 {
		t.Fatalf("duplicate user filepass = %+v, err=%v", res, err)
	}
	if res, err := auth.AuthenticateRequest(svc.authn, auth.Request{User: "alice", Pass: "clipass", SrcIP: "127.0.0.1", SPS: true}); err != nil || res.OK {
		t.Fatalf("duplicate user clipass should fail: %+v, err=%v", res, err)
	}
	res, err = auth.AuthenticateRequest(svc.authn, auth.Request{User: "cliuser", Pass: "cpass", SrcIP: "127.0.0.1", SPS: true})
	if err != nil || !res.OK || res.UserConns != 4 || res.UserRate != 2048 {
		t.Fatalf("cliuser = %+v, err=%v", res, err)
	}
}
