package sps

import (
	"testing"

	"goproxy/auth"
	"goproxy/utils"
)

type opaqueRequestAuth struct {
	request auth.Request
	result  auth.Result
}

func (a *opaqueRequestAuth) Authenticate(_, _, _ string) (bool, error) {
	return a.result.OK, nil
}

func (a *opaqueRequestAuth) AuthenticateRequest(req auth.Request) (auth.Result, error) {
	a.request = req
	return a.result, nil
}

func TestAuthenticateOpaqueSendsDocumentedContextAndAppliesPolicy(t *testing.T) {
	a := &opaqueRequestAuth{result: auth.Result{OK: true, IPConns: 1, UserRate: 123}}
	s := &Service{
		cfg:       Config{AuthNoUser: true},
		authn:     a,
		userLimit: auth.NewUserConnLimiter(),
		ipLimit:   auth.NewUserConnLimiter(),
		keyRate:   utils.NewKeyedConnRateLimiter(),
	}
	result, release, ok := s.authenticateOpaque(t.Context(), "127.0.0.1:50000", "127.0.0.1:33080", "", "socks")
	if !ok {
		t.Fatal("opaque authentication was rejected")
	}
	defer release()
	if a.request.Target != "" || a.request.Service != "socks" || !a.request.SPS {
		t.Fatalf("unexpected auth request: %+v", a.request)
	}
	if result.UserRate != 123 {
		t.Fatalf("policy was not returned: %+v", result)
	}
	if _, _, second := s.authenticateOpaque(t.Context(), "127.0.0.1:50001", "127.0.0.1:33080", "other:80", "socks"); second {
		t.Fatal("IP connection policy was not enforced")
	}
}

func TestAuthenticateOpaqueRequiresAuthNoUser(t *testing.T) {
	a := &opaqueRequestAuth{result: auth.Result{OK: true}}
	s := &Service{cfg: Config{}, authn: a}
	if _, _, ok := s.authenticateOpaque(t.Context(), "127.0.0.1:1", "127.0.0.1:2", "example.com:80", "http"); ok {
		t.Fatal("opaque protocol bypassed credential-required authentication")
	}
}
