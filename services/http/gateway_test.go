package http

import "testing"

func TestGatewayTargetMatching(t *testing.T) {
	s := &Service{cfg: Config{
		GatewayIP: "23.23.23.23, [2001:db8::1]",
	}}
	if !s.isGatewayTarget("23.23.23.23:80") {
		t.Fatal("expected IPv4 gateway target match")
	}
	if !s.isGatewayTarget("[2001:db8::1]:443") {
		t.Fatal("expected IPv6 gateway target match")
	}
	if s.isGatewayTarget("198.51.100.10:80") {
		t.Fatal("unexpected non-gateway target match")
	}
}

func TestGatewayListenTargetDetectsProxyLoop(t *testing.T) {
	s := &Service{cfg: Config{
		LocalAddrs: []string{":33080", "127.0.0.1:38080"},
	}}
	if !s.isGatewayListenTarget("23.23.23.23:33080", "0.0.0.0:33080") {
		t.Fatal("expected listener port loop detection")
	}
	if !s.isGatewayListenTarget("23.23.23.23:38080", "0.0.0.0:33080") {
		t.Fatal("expected configured local port loop detection")
	}
	if s.isGatewayListenTarget("23.23.23.23:80", "0.0.0.0:33080") {
		t.Fatal("unexpected loop detection for non-listener port")
	}
}

func TestSplitGatewayIPsAcceptsCommaAndWhitespace(t *testing.T) {
	got := splitGatewayIPs("23.23.23.23, 198.51.100.10 [2001:db8::1]:443")
	want := []string{"23.23.23.23", "198.51.100.10", "2001:db8::1"}
	if len(got) != len(want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	}
}
