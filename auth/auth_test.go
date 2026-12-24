package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/transport"
	"goproxy/utils"

	"github.com/gobwas/ws"
)

func TestAPIAuthAcceptsNoContent(t *testing.T) {
	var seenQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := NewAPIAuth(srv.URL, 0)
	ok, err := a.Authenticate("user", "pass", "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected 204 response to authenticate")
	}
	if seenQuery == "" {
		t.Fatal("expected query parameters to be sent")
	}
}

func TestAPIAuthRejectsNonZeroJSONCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":1}`))
	}))
	defer srv.Close()

	a := NewAPIAuth(srv.URL, 0)
	ok, err := a.Authenticate("user", "bad", "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}
	if ok {
		t.Fatal("expected non-zero code to reject authentication")
	}
}

func TestAPIAuthRejectsHTTP200EvenWithZeroJSONCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()

	a := NewAPIAuth(srv.URL, 0)
	ok, err := a.Authenticate("user", "pass", "127.0.0.1")
	if err != nil {
		t.Fatalf("Authenticate returned error: %v", err)
	}
	if ok {
		t.Fatal("only HTTP 204 may authenticate according to the documented API")
	}
}

func TestAPIAuthParsesPolicyHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("userconns", "2")
		w.Header().Set("ipconns", "3")
		w.Header().Set("userrate", "2048")
		w.Header().Set("iprate", "4096")
		w.Header().Set("userTotalRate", "8192")
		w.Header().Set("ipTotalRate", "16384")
		w.Header().Set("portTotalRate", "32768")
		w.Header().Set("userqps", "4")
		w.Header().Set("ipqps", "5")
		w.Header().Set("upstream", "127.0.0.1:8080")
		w.Header().Set("outgoing", "127.0.0.2")
		w.Header().Set("RotationTime", "60")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := NewAPIAuth(srv.URL, 0)
	result, err := a.AuthenticateResult("user", "pass", "127.0.0.1")
	if err != nil {
		t.Fatalf("AuthenticateResult returned error: %v", err)
	}
	if !result.OK {
		t.Fatal("expected auth to succeed")
	}
	if result.UserConns != 2 || result.IPConns != 3 || result.UserRate != 2048 ||
		result.IPRate != 4096 || result.UserTotalRate != 8192 || result.IPTotalRate != 16384 ||
		result.PortTotalRate != 32768 || result.UserQPS != 4 || result.IPQPS != 5 ||
		result.Upstream != "127.0.0.1:8080" || result.Outgoing != "127.0.0.2" ||
		result.RotationTime != time.Minute {
		t.Fatalf("unexpected policy: %+v", result)
	}
}

func TestAPIAuthSelectsOutgoingFromCIDRAndRange(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.7",
		"127.0.0.7/32",
		"127.0.0.7-127.0.0.7",
		"2001:db8::7/128",
		"2001:db8::7-2001:db8::7",
	} {
		got, err := selectOutgoingIP(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got != "127.0.0.7" && got != "2001:db8::7" {
			t.Fatalf("%s selected %q", raw, got)
		}
	}
}

func TestAPIAuthOutgoingRotationCachesSelection(t *testing.T) {
	a := NewAPIAuth("http://127.0.0.1", 0)
	first, err := a.selectOutgoing("127.0.0.7-127.0.0.7", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.selectOutgoing("127.0.0.8-127.0.0.8", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if first != "127.0.0.7" || second != "127.0.0.8" {
		t.Fatalf("unexpected selections: %s %s", first, second)
	}
	again, err := a.selectOutgoing("127.0.0.7-127.0.0.7", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatalf("rotation cache = %s, want %s", again, first)
	}
}

type rotationEntropy struct {
	first, resume chan struct{}
	draws         atomic.Uint32
}

func (e *rotationEntropy) Read(p []byte) (int, error) {
	draw := e.draws.Add(1)
	if draw == 1 {
		close(e.first)
		<-e.resume
	}
	for i := range p {
		p[i] = byte(draw)
	}
	return len(p), nil
}

func TestConcurrentOutgoingRotation(t *testing.T) {
	a := NewAPIAuth("http://127.0.0.1", 0)
	defer a.Close()
	const pool = "2001:db8::/120"
	const other = "127.0.0.1"
	if _, err := a.selectOutgoing(other, time.Minute); err != nil {
		t.Fatal(err)
	}
	// This nonparallel test controls only the entropy input to crypto/rand.Int.
	// A /120 consumes one byte, so successive draws choose distinct addresses.
	source := &rotationEntropy{first: make(chan struct{}), resume: make(chan struct{})}
	original := rand.Reader
	rand.Reader = source
	resume := sync.OnceFunc(func() { close(source.resume) })
	var workers sync.WaitGroup
	defer func() {
		resume()
		workers.Wait()
		rand.Reader = original
	}()
	lookup := func(raw string) <-chan string {
		result := make(chan string, 1)
		workers.Go(func() {
			ip, err := a.selectOutgoing(raw, time.Minute)
			if err != nil {
				t.Error(err)
			}
			result <- ip
		})
		return result
	}
	first := lookup(pool)
	select {
	case <-source.first:
	case <-time.After(3 * time.Second):
		t.Fatal("first address selection did not start")
	}
	select {
	case ip := <-lookup(other):
		if ip != other {
			t.Fatalf("unrelated cached address = %q, want %q", ip, other)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a stalled selection blocked another pool's cached address")
	}
	second := lookup(pool)
	// A per-key implementation may share the in-flight draw. Release it in
	// that case too; the externally visible requirement is one stable address.
	unblock := time.AfterFunc(time.Second, resume)
	defer unblock.Stop()
	secondIP := <-second
	resume()
	if firstIP := <-first; firstIP == "" || firstIP != secondIP {
		t.Fatalf("one rotation interval returned %q and %q", firstIP, secondIP)
	}
}

func TestFileAuthCloseStopsWatcher(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.txt")
	if err := os.WriteFile(path, []byte("u:p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewFileAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.closed:
	default:
		t.Fatal("watcher did not stop")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAPIAuthRequestSendsContextParams(t *testing.T) {
	var q url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.Query()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := NewAPIAuth(srv.URL, 0)
	result, err := a.AuthenticateRequest(Request{
		User:       "u",
		Pass:       "p",
		SrcIP:      "127.0.0.1",
		ClientAddr: "127.0.0.1:50000",
		LocalAddr:  "127.0.0.1:8080",
		Target:     "example.com:443",
		Service:    "sps",
		SPS:        true,
	})
	if err != nil || !result.OK {
		t.Fatalf("AuthenticateRequest = %+v, %v", result, err)
	}
	for key, want := range map[string]string{
		"user":        "u",
		"pass":        "p",
		"ip":          "127.0.0.1",
		"client_addr": "127.0.0.1:50000",
		"local_addr":  "127.0.0.1:8080",
		"target":      "example.com:443",
		"service":     "sps",
		"sps":         "1",
	} {
		if got := q.Get(key); got != want {
			t.Fatalf("%s = %q, want %q (query=%v)", key, got, want, q)
		}
	}
}

func TestAPIAuthRequestSendsExplicitNonSPSFlag(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("sps")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	result, err := NewAPIAuth(srv.URL, 0).AuthenticateRequest(Request{Service: "http"})
	if err != nil || !result.OK {
		t.Fatalf("AuthenticateRequest = %+v, %v", result, err)
	}
	if got != "0" {
		t.Fatalf("sps = %q, want 0", got)
	}
}

func TestUserConnLimiter(t *testing.T) {
	limiter := NewUserConnLimiter()
	release, ok := limiter.Acquire("u", 1)
	if !ok {
		t.Fatal("first acquire should succeed")
	}
	if _, ok := limiter.Acquire("u", 1); ok {
		t.Fatal("second acquire should be limited")
	}
	release()
	if _, ok := limiter.Acquire("u", 1); !ok {
		t.Fatal("acquire after release should succeed")
	}
}

func TestFileAuthParsesLocalPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.txt")
	if err := os.WriteFile(path, []byte("u:p:2:1K:http://127.0.0.1:8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewFileAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.AuthenticateResult("u", "p", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.UserConns != 2 || result.UserRate != 1024 || result.Upstream != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected result: %+v", result)
	}
	ok, err := a.Authenticate("u", "bad", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("bad password should fail")
	}
}

func TestStaticAuthParsesLocalPolicy(t *testing.T) {
	a := NewStaticAuth([]string{"u:p:3:2M:socks5://127.0.0.1:1080"})
	result, err := a.AuthenticateResult("u", "p", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.UserConns != 3 || result.UserRate != 2*1024*1024 || result.Upstream != "socks5://127.0.0.1:1080" {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestStaticAuthStrictRejectsInvalidPolicy(t *testing.T) {
	if _, err := NewStaticAuthStrict([]string{"u:p:not-a-number"}); err == nil {
		t.Fatal("expected invalid connection limit to fail")
	}
}

func TestIPLimitAuthOverlaysIPPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip-limit.txt")
	data := "127.0.0.1:4:2K:http://127.0.0.1:9000\n10.0.0.0/24:8:1K:http://10.0.0.1:9000\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	inner := NewStaticAuth([]string{"u:p:2:4K:"})
	a, err := NewIPLimitAuth(inner, path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	result, err := a.AuthenticateRequest(Request{User: "u", Pass: "p", SrcIP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.UserConns != 2 || result.UserRate != 4096 || result.IPConns != 4 ||
		result.IPRate != 2048 || result.Upstream != "http://127.0.0.1:9000" {
		t.Fatalf("unexpected exact IP policy: %+v", result)
	}
	result, err = a.AuthenticateRequest(Request{User: "u", Pass: "p", SrcIP: "10.0.0.99:5000"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.IPConns != 8 || result.IPRate != 1024 || result.Upstream != "http://10.0.0.1:9000" {
		t.Fatalf("unexpected CIDR policy: %+v", result)
	}
}

func TestIPLimitAuthCanRunWithoutCredentialAuth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip-limit.txt")
	if err := os.WriteFile(path, []byte("127.0.0.1:1:512:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewIPLimitAuth(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	result, err := a.AuthenticateRequest(Request{SrcIP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.IPConns != 1 || result.IPRate != 512 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestAPIAuthCachesSuccess(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := NewAPIAuthWithCache(srv.URL, 0, time.Minute, 0)
	for i := 0; i < 2; i++ {
		ok, err := a.Authenticate("user", "pass", "127.0.0.1")
		if err != nil || !ok {
			t.Fatalf("Authenticate = %v, %v", ok, err)
		}
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestAuthCacheKeyScope(t *testing.T) {
	req := Request{User: "u", Pass: "p", SrcIP: "::1", ClientAddr: "[::1]:50000",
		LocalAddr: "[::1]:8080", Target: "site.test:443", Service: "socks"}
	for _, tc := range []struct {
		name   string
		change func(*Request)
		same   bool
	}{
		{"peer port", func(r *Request) { r.ClientAddr = "[::1]:50001" }, true},
		{"peer IP", func(r *Request) { r.ClientAddr = "[::2]:50000" }, false},
		{"source IP", func(r *Request) { r.SrcIP = "::2" }, false},
		{"listener", func(r *Request) { r.LocalAddr = "[::1]:8081" }, false},
		{"target", func(r *Request) { r.Target = "site.test:80" }, false},
		{"service", func(r *Request) { r.Service = "http" }, false},
		{"SPS", func(r *Request) { r.SPS = true }, false},
		{"username", func(r *Request) { r.User += "x" }, false},
		{"password", func(r *Request) { r.Pass += "x" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := req
			tc.change(&other)
			if (authCacheKey(req) == authCacheKey(other)) != tc.same {
				t.Fatal("incorrect auth cache scope")
			}
		})
	}
	first, second := req, req
	first.Pass, second.Pass = "\xfe", "\xff"
	if authCacheKey(first) == authCacheKey(second) {
		t.Fatal("distinct credential octets share a cache key")
	}
}

func TestAPIAuthCacheInvalidationByUserAndIP(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	a := NewAPIAuthWithCache(srv.URL, time.Second, time.Hour, time.Hour)
	requests := []Request{
		{User: "alice", Pass: "p", SrcIP: "127.0.0.1"},
		{User: "bob", Pass: "p", SrcIP: "127.0.0.2"},
	}
	for _, req := range requests {
		if result, err := a.AuthenticateRequest(req); err != nil || !result.OK {
			t.Fatalf("initial auth = %+v, %v", result, err)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("initial calls = %d, want 2", got)
	}
	a.InvalidateCache("alice", "")
	_, _ = a.AuthenticateRequest(requests[0])
	_, _ = a.AuthenticateRequest(requests[1])
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("calls after user invalidation = %d, want 3", got)
	}
	a.InvalidateCache("", "127.0.0.2")
	_, _ = a.AuthenticateRequest(requests[1])
	if got := atomic.LoadInt32(&calls); got != 4 {
		t.Fatalf("calls after IP invalidation = %d, want 4", got)
	}
}

func TestInvalidationDuringAPICallPreventsStaleCacheWrite(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	defer unblock()
	a := NewAPIAuthWithCache(srv.URL, 5*time.Second, time.Minute, time.Minute)
	defer a.Close()
	first := make(chan error, 1)
	go func() {
		_, err := a.Authenticate("alice", "p", "192.0.2.1")
		first <- err
	}()
	select {
	case <-started:
	case err := <-first:
		t.Fatalf("authentication ended before the callback arrived: %v", err)
	}
	a.InvalidateCache("alice", "")
	unblock()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ok, err := a.Authenticate("alice", "p", "192.0.2.1"); err != nil || ok {
			t.Fatalf("authentication after invalidation returned %t, %v", ok, err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("got %d API calls, want one original decision and one new decision", calls.Load())
	}
}

func TestCompositeAuthUsesDocumentedPolicyPriority(t *testing.T) {
	const (
		userParent = "http://user.example.test:8080"
		ipParent   = "http://ip.example.test:8080"
		apiParent  = "http://api.example.test:8080"
	)
	dir := t.TempDir()
	userFile := filepath.Join(dir, "users")
	if err := os.WriteFile(userFile, []byte("local:p:8:800:"+userParent+"\nsplit:p:8::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ipFile := filepath.Join(dir, "ip.limit")
	if err := os.WriteFile(ipFile, []byte("192.0.2.1:4:400:"+ipParent+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("user") != "ip-only" {
			w.Header().Set("userconns", "2")
			w.Header().Set("userrate", "200")
		}
		w.Header().Set("ipconns", "1")
		w.Header().Set("iprate", "100")
		w.Header().Set("upstream", apiParent)
		w.Header().Set("userTotalRate", "4096")
		w.Header().Set("outgoing", "192.0.2.9")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	local, err := NewFileAuth(userFile)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := NewCompositeAuth(local, NewAPIAuth(srv.URL, 0), ipFile)
	if err != nil {
		local.Close()
		t.Fatal(err)
	}
	defer combined.Close()
	for _, tc := range []struct {
		name string
		req  Request
		want Result
	}{
		{
			"user file before IP file",
			Request{User: "local", Pass: "p", SrcIP: "192.0.2.1"},
			Result{UserConns: 8, UserRate: 800, IPRate: 400, Upstream: userParent},
		},
		{
			"user file count and IP file rate",
			Request{User: "split", Pass: "p", SrcIP: "192.0.2.1"},
			Result{UserConns: 8, IPRate: 400, Upstream: ipParent},
		},
		{
			"API accepts a different password for a local username",
			Request{User: "local", Pass: "rotated", SrcIP: "192.0.2.1"},
			Result{IPConns: 4, IPRate: 400, Upstream: ipParent},
		},
		{
			"API user absent from both files",
			Request{User: "remote", Pass: "p", SrcIP: "192.0.2.2"},
			Result{UserConns: 2, UserRate: 200, IPRate: 100, Upstream: apiParent},
		},
		{
			"API provides only IP limits",
			Request{User: "ip-only", Pass: "p", SrcIP: "192.0.2.2"},
			Result{IPConns: 1, IPRate: 100, Upstream: apiParent},
		},
		{
			"anonymous approval retains the IP counter",
			Request{SrcIP: "192.0.2.2"},
			Result{UserConns: 2, IPConns: 1, UserRate: 200, IPRate: 100, Upstream: apiParent},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			want.OK = true
			want.UserTotalRate = 4096
			want.Outgoing = "192.0.2.9"
			got, err := combined.AuthenticateRequest(tc.req)
			if err != nil || got != want {
				t.Fatalf("got %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

func TestCompositeAuthLocalFileConnectionLimitRequiresMatchingCredentials(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users")
	if err := os.WriteFile(users, []byte("member:p:2:0:\nshared:p:0:0:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	limits := filepath.Join(dir, "ip.limit")
	if err := os.WriteFile(limits, []byte("192.0.2.1:1:512:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	local, err := NewFileAuth(users)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := NewCompositeAuth(local, nil, limits)
	if err != nil {
		local.Close()
		t.Fatal(err)
	}
	defer combined.Close()

	for _, tc := range []struct {
		name, user, pass string
		want             Result
	}{
		{"user limit", "member", "p", Result{OK: true, UserConns: 2, IPRate: 512}},
		{"IP fallback", "shared", "p", Result{OK: true, IPConns: 1, IPRate: 512}},
		{"wrong password", "member", "wrong", Result{}},
		{"anonymous", "", "", Result{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := combined.AuthenticateRequest(Request{User: tc.user, Pass: tc.pass, SrcIP: "192.0.2.1"})
			if err != nil || got != tc.want {
				t.Fatalf("policy = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestCompositeAuthRequiresAPIAuthorization(t *testing.T) {
	var approve atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("userconns", "1")
		w.Header().Set("upstream", "http://api.example.test:8080")
		w.Header().Set("outgoing", "192.0.2.9")
		if !approve.Load() || r.URL.Query().Get("user") != "local" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	api := NewAPIAuthWithCache(srv.URL, 0, 0, time.Hour)
	local := NewStaticAuth([]string{"local:p:8:800:"})
	combined, err := NewCompositeAuth(local, api, "")
	if err != nil {
		t.Fatal(err)
	}
	defer combined.Close()
	req := Request{User: "local", Pass: "p", SrcIP: "192.0.2.1"}
	if got, err := combined.AuthenticateRequest(req); err != nil || got != (Result{}) {
		t.Errorf("local password with API 403 = %+v, %v", got, err)
	}
	approve.Store(true)
	if got, err := api.AuthenticateRequest(req); err != nil || got != (Result{}) {
		t.Errorf("cached API denial carried policy: %+v, %v", got, err)
	}
	if got, err := combined.AuthenticateRequest(req); err != nil || got != (Result{}) {
		t.Errorf("local password with cached API denial = %+v, %v", got, err)
	}
	combined.InvalidateCache(req.User, "")
	want := Result{OK: true, UserConns: 8, UserRate: 800, Upstream: "http://api.example.test:8080", Outgoing: "192.0.2.9"}
	if got, err := combined.AuthenticateRequest(req); err != nil || got != want {
		t.Fatalf("after API approval got %+v, %v; want %+v", got, err, want)
	}
	if got, err := combined.AuthenticateRequest(Request{SrcIP: req.SrcIP}); err != nil || got != (Result{}) {
		t.Fatalf("anonymous request denied by API = %+v, %v", got, err)
	}
}

func TestCompositeAuthRejectsRedirectAndTransportFailure(t *testing.T) {
	const marker = "auth-credential-marker"
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/approved" {
			followed.Store(true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != marker || pass != marker || r.URL.Query().Get("token") != marker || r.URL.Query().Get("pass") != marker {
			t.Error("configured API did not receive its credentials and the client credentials")
		}
		if r.URL.Query().Get("target") == "malformed-location" {
			w.Header().Set("Location", "/%zz?key="+marker)
			w.WriteHeader(http.StatusFound)
			return
		}
		http.Redirect(w, r, "/approved", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	endpoint, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	endpoint.User = url.UserPassword(marker, marker)
	endpoint.RawQuery = "token=" + marker
	combined, err := NewCompositeAuth(NewStaticAuth([]string{"local:" + marker}), NewAPIAuth(endpoint.String(), 0), "")
	if err != nil {
		t.Fatal(err)
	}
	defer combined.Close()
	req := Request{User: "local", Pass: marker, SrcIP: "192.0.2.1"}
	if got, err := combined.AuthenticateRequest(req); err != nil || got != (Result{}) || followed.Load() {
		t.Error("redirect did not produce a denial at the configured endpoint")
	}
	req.Target = "malformed-location"
	if got, err := combined.AuthenticateRequest(req); err != nil || got != (Result{}) {
		t.Error("malformed redirect should be an ordinary non-204 denial")
	}
	srv.Close()
	got, err := combined.AuthenticateRequest(req)
	var transportErr *url.Error
	var dialErr *net.OpError
	if got != (Result{}) || !errors.As(err, &transportErr) || !errors.As(err, &dialErr) || transportErr.URL != srv.URL {
		t.Fatal("unavailable API should return a denial, the endpoint origin and the underlying dial error")
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if strings.Contains(cause.Error(), marker) {
			t.Fatal("authentication transport error exposed a credential")
		}
	}
}

func TestAPIAuthConfigurationErrorsKeepCredentialsOutOfTheErrorChain(t *testing.T) {
	const bad = "http://private-config-marker:private-config-marker@proxy.example.test:invalid-port/?key=private-config-marker"
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("invalid configuration reached the API")
	}))
	defer srv.Close()
	for _, pair := range []struct{ endpoint, proxy string }{{bad, ""}, {srv.URL, bad}} {
		a := NewAPIAuthWithCacheProxy(pair.endpoint, 0, 0, 0, pair.proxy)
		result, err := a.AuthenticateRequest(Request{Pass: "private-config-marker"})
		a.Close()
		var requestErr *url.Error
		if result != (Result{}) || !errors.As(err, &requestErr) {
			t.Fatal("expected an authentication URL error")
		}
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			if strings.Contains(cause.Error(), "private-config-marker") {
				t.Fatal("configuration error included credentials")
			}
		}
	}
}

func TestAPIUpstreamWebSocketPeerSeesOnlyRoutingQuery(t *testing.T) {
	const marker = "upstream-private-marker"
	const path = "/t%2Fblue"
	const routing = "z=2&route=a%2Fb&route=b+two&flag"
	observed := make(chan string, 1)
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Authorization") != "" {
			t.Error("expected a WS upgrade without proxy credentials in HTTP headers")
		}
		select {
		case observed <- r.RequestURI:
		default:
			t.Error("unexpected extra WS handshake")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer peer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Certificate().Raw})
	key := base64.StdEncoding.EncodeToString([]byte(marker))
	local := url.Values{
		"parent-tls-single": {"true"}, "timeout": {"3000"},
		"m": {"aes-192-cfb"}, "k": {marker},
		"cert": {key}, "key": {key}, "ca": {base64.StdEncoding.EncodeToString(ca)},
	}
	host := peer.Listener.Addr().String()
	userHost := marker + ":" + marker + "@" + host
	query := "z=2&" + local.Encode() + "&route=a%2Fb&route=b+two&flag#4"
	raw := map[string]string{
		"http":  "http://" + userHost + path + "?parent-type=wss&" + query,
		"socks": "socks5wss://" + userHost + path + "?" + query,
		"bare":  host + path + "?parent-type=wss&" + query,
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("upstream", raw[r.URL.Query().Get("user")])
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()
	a := NewAPIAuth(api.URL, 0)
	defer a.Close()
	for _, name := range []string{"http", "socks", "bare"} {
		t.Run(name, func(t *testing.T) {
			policy, err := a.AuthenticateRequest(Request{Service: "http", User: name})
			if err != nil || !policy.OK {
				t.Fatal("API did not approve the test upstream")
			}
			ep, err := utils.ParseUpstreamEndpoint(utils.SelectUpstream(policy.Upstream), "http")
			if err != nil || string(ep.KeyBytes) != marker || (name != "bare" && (ep.User != marker || ep.Pass != marker)) {
				t.Fatal("upstream credentials were lost during local configuration")
			}
			dialer, err := transport.NewDialer(transport.Options{
				Type: ep.Transport, CABytes: ep.CABytes, CertBytes: ep.CertBytes, KeyBytes: ep.KeyBytes,
				TLSSingle: ep.TLSSingle, Timeout: ep.Timeout,
				WSCipher: (utils.WSCipherConfig{}).WithQuery(ep.RawQuery),
			})
			if err != nil {
				t.Fatal("could not configure the WSS dialer")
			}
			conn, err := dialer.Dial(context.Background(), ep.Addr)
			if conn != nil {
				conn.Close()
			}
			select {
			case uri := <-observed:
				if uri != path+"?"+routing {
					t.Error("WS peer received a different path or query")
				}
			default:
				t.Error("configured WS peer did not receive the handshake")
			}
			if !errors.Is(err, ws.StatusError(http.StatusForbidden)) {
				t.Fatal("expected the configured WS peer to reject the handshake")
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				if strings.Contains(cause.Error(), marker) || strings.Contains(cause.Error(), url.QueryEscape(key)) || strings.Contains(cause.Error(), key) {
					t.Fatal("WS dial failure exposed upstream credentials")
				}
			}
		})
	}
}

func TestAPIAuthUsesHTTPProxy(t *testing.T) {
	var proxySawRequest bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxySawRequest = true
		if r.URL.Scheme != "http" || r.URL.Host == "" {
			t.Errorf("proxy got non-absolute URL: %s", r.URL.String())
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()

	a := NewAPIAuthWithCacheProxy("http://auth.example.test/check", time.Second, 0, 0, proxy.URL)
	ok, err := a.Authenticate("u", "p", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || !proxySawRequest {
		t.Fatalf("ok=%v proxySawRequest=%v", ok, proxySawRequest)
	}
}

func TestLocalAuthCombinesFileAndStaticWithFilePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth-file")
	content := "alice:filepass:2:1K:http://127.0.0.1:9001\nfileonly:secret:3:2K:\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	fa, err := NewFileAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := NewStaticAuthStrict([]string{
		"alice:staticpass:9:9K:http://127.0.0.1:9999",
		"staticonly:clipass:4:4K:",
	})
	if err != nil {
		_ = fa.Close()
		t.Fatal(err)
	}
	local := NewLocalAuth(fa, sa)
	t.Cleanup(func() { _ = Close(local) })

	// Duplicate username: FileAuth credentials & policy win.
	res, err := AuthenticateRequest(local, Request{User: "alice", Pass: "filepass", SrcIP: "127.0.0.1"})
	if err != nil || !res.OK || res.UserConns != 2 || res.UserRate != 1024 || res.Upstream != "http://127.0.0.1:9001" {
		t.Fatalf("alice filepass = %+v, err=%v", res, err)
	}
	// Duplicate username with StaticAuth password MUST be rejected (no fallback on wrong password).
	if res, err := AuthenticateRequest(local, Request{User: "alice", Pass: "staticpass", SrcIP: "127.0.0.1"}); err != nil || res.OK {
		t.Fatalf("alice staticpass unexpectedly succeeded: %+v, err=%v", res, err)
	}
	// File-only user works.
	res, err = AuthenticateRequest(local, Request{User: "fileonly", Pass: "secret", SrcIP: "127.0.0.1"})
	if err != nil || !res.OK || res.UserConns != 3 || res.UserRate != 2048 {
		t.Fatalf("fileonly = %+v, err=%v", res, err)
	}
	// Static-only user falls back cleanly.
	res, err = AuthenticateRequest(local, Request{User: "staticonly", Pass: "clipass", SrcIP: "127.0.0.1"})
	if err != nil || !res.OK || res.UserConns != 4 || res.UserRate != 4096 {
		t.Fatalf("staticonly = %+v, err=%v", res, err)
	}
	// Wrong password on static-only user rejected.
	if res, err := AuthenticateRequest(local, Request{User: "staticonly", Pass: "wrong", SrcIP: "127.0.0.1"}); err != nil || res.OK {
		t.Fatalf("staticonly wrong pass unexpectedly succeeded: %+v, err=%v", res, err)
	}
}
