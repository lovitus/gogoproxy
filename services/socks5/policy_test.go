package socks5

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goproxy/auth"
	"goproxy/filter"
	"goproxy/utils"
)

func TestSocksAuthPairsAndIPLimitProduceRuntimePolicy(t *testing.T) {
	ipLimit := filepath.Join(t.TempDir(), "ip-limit.txt")
	if err := os.WriteFile(ipLimit, []byte("127.0.0.1:4:2K:socks5://127.0.0.1:9000\n"), 0o600); err != nil {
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
	result, err := auth.AuthenticateRequest(svc.authn, auth.Request{User: "u", Pass: "p", SrcIP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.UserConns != 2 || result.UserRate != 1024 ||
		result.IPConns != 0 || result.IPRate != 2048 || result.Upstream != "socks5://127.0.0.1:9000" {
		t.Fatalf("unexpected policy: %+v", result)
	}
}

func TestSocksNoUserSharesUserTotalRate(t *testing.T) {
	svc := &Service{byteRate: utils.NewKeyedByteRateLimiter()}
	policy := auth.Result{UserTotalRate: 1024}
	a, releaseA := svc.acquireTotalLimiter("", "127.0.0.1:1", "127.0.0.1:1080", policy)
	defer releaseA()
	b, releaseB := svc.acquireTotalLimiter("", "127.0.0.2:2", "127.0.0.1:1080", policy)
	defer releaseB()
	if a == nil || a != b {
		t.Fatal("empty usernames did not share userTotalRate")
	}
}

func TestSocksIPLimitCanRunWithoutCredentialAuth(t *testing.T) {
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
	result, err := auth.AuthenticateRequest(svc.authn, auth.Request{SrcIP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.IPConns != 1 || result.IPRate != 512 {
		t.Fatalf("unexpected policy: %+v", result)
	}
}

func TestSocksRejectsInvalidStaticAuthPolicy(t *testing.T) {
	if _, err := New(Config{AuthPairs: []string{"u:p:not-a-number"}}); err == nil {
		t.Fatal("expected invalid auth pair to fail")
	}
}

func TestSocksRejectsLuminatiParentAndAPIUpstream(t *testing.T) {
	for _, parent := range []string{
		"socks5://127.0.0.1:1080?luminati=true",
		"socks5://127.0.0.1:1080?luminati=1",
	} {
		_, err := New(Config{ParentAddrs: []string{parent}, ParentType: "tcp"})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "luminati") || !strings.Contains(strings.ToLower(err.Error()), "unsupported") {
			t.Fatalf("New(%q) error = %v, want explicit unsupported luminati error", parent, err)
		}
	}

	svc, err := New(Config{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	var bound net.Addr
	_, err = svc.dialViaParent(t.Context(), "example.test:80", "127.0.0.1:10000", "127.0.0.1:1080",
		auth.Result{Upstream: "socks5://127.0.0.1:1080?luminati=true"}, &bound)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "luminati") || !strings.Contains(strings.ToLower(err.Error()), "unsupported") {
		t.Fatalf("dialViaParent API luminati error = %v, want explicit unsupported luminati error", err)
	}
	_, _, err = svc.selectUDPParent("127.0.0.1:10000", "example.test:53",
		auth.Result{Upstream: "socks5://127.0.0.1:1080?luminati=true"})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "luminati") || !strings.Contains(strings.ToLower(err.Error()), "unsupported") {
		t.Fatalf("selectUDPParent API luminati error = %v, want explicit unsupported luminati error", err)
	}
}

func TestSocksCombinesAuthFileAndAuthPairs(t *testing.T) {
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

	res, err := auth.AuthenticateRequest(svc.authn, auth.Request{User: "alice", Pass: "filepass", SrcIP: "127.0.0.1"})
	if err != nil || !res.OK || res.UserConns != 2 || res.UserRate != 1024 {
		t.Fatalf("duplicate user filepass = %+v, err=%v", res, err)
	}
	if res, err := auth.AuthenticateRequest(svc.authn, auth.Request{User: "alice", Pass: "clipass", SrcIP: "127.0.0.1"}); err != nil || res.OK {
		t.Fatalf("duplicate user clipass should fail: %+v, err=%v", res, err)
	}
	res, err = auth.AuthenticateRequest(svc.authn, auth.Request{User: "cliuser", Pass: "cpass", SrcIP: "127.0.0.1"})
	if err != nil || !res.OK || res.UserConns != 4 || res.UserRate != 2048 {
		t.Fatalf("cliuser = %+v, err=%v", res, err)
	}
}

func TestSocksStandaloneGeoSiteWithoutGeoCountry(t *testing.T) {
	geoSiteFile := filepath.Join(t.TempDir(), "geosite.txt")
	if err := os.WriteFile(geoSiteFile, []byte("proxied.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		ParentAddrs: []string{"127.0.0.1:1080"},
		ParentType:  "tcp",
		Intelligent: "direct",
		GeoSiteFile: geoSiteFile,
		GeoCountry:  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	if got := svc.udpRouteDecision(t.Context(), "sub.proxied.invalid:53", auth.Result{}); got != filter.DecisionProxy {
		t.Fatalf("udpRouteDecision GeoSite match = %v, want DecisionProxy", got)
	}
	if got := svc.udpRouteDecision(t.Context(), "direct.invalid:53", auth.Result{}); got != filter.DecisionDirect {
		t.Fatalf("udpRouteDecision non-match = %v, want DecisionDirect", got)
	}
}
