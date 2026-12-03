package socks5

import (
	"os"
	"path/filepath"
	"testing"

	"goproxy/auth"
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
