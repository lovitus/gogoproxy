package filter

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDomainFilterLoadsProtocolSpecs(t *testing.T) {
	blocked := "base64://" + base64.StdEncoding.EncodeToString([]byte("blocked.example\n"))
	direct := "str://direct.example, example.org, # ignored"
	f := NewDomainFilter(blocked, direct)
	if got := f.Decide("www.blocked.example:443"); got != DecisionProxy {
		t.Fatalf("blocked decision = %v, want proxy", got)
	}
	if got := f.Decide("api.direct.example:443"); got != DecisionDirect {
		t.Fatalf("direct decision = %v, want direct", got)
	}
	if got := f.Decide("www.example.org:443"); got != DecisionDirect {
		t.Fatalf("trimmed direct decision = %v, want direct", got)
	}
}

func TestWildcardMatchHandlesAdversarialPatternLinearly(t *testing.T) {
	pattern := strings.Repeat("*a", 2000) + "b"
	value := strings.Repeat("a", 2000) + "c"
	if wildcardMatch(pattern, value) {
		t.Fatal("adversarial non-match unexpectedly matched")
	}
}

func TestIPFilterWildcard(t *testing.T) {
	f := NewIPFilter("str://192.168.*.*,10.0.1?.1", "")
	if !f.Allow("192.168.2.3:1234") {
		t.Fatal("expected wildcard allow")
	}
	if !f.Allow("10.0.12.1") {
		t.Fatal("expected ? wildcard allow")
	}
	if f.Allow("172.16.0.1") {
		t.Fatal("expected non-matching IP to be denied by allow list")
	}
}

func TestAccessFilterOnlyStopAndPort(t *testing.T) {
	only := NewAccessFilter("str://*.example.com", "str://blocked.example.com", "str://22")
	if !only.Allow("www.example.com:443") {
		t.Fatal("expected only-list host to pass")
	}
	if only.Allow("other.test:443") {
		t.Fatal("expected host outside only-list to be blocked")
	}
	if only.Allow("www.example.com:22") {
		t.Fatal("expected stop port to be blocked")
	}

	stop := NewAccessFilter("", "str://**.blocked.com", "")
	if stop.Allow("a.b.blocked.com:80") {
		t.Fatal("expected stop wildcard to block")
	}
}

func TestDocumentedAllowListPrecedenceAndWildcardDepth(t *testing.T) {
	domains := NewAccessFilter("str://*.one.test,**.many.test,?.short.test,192.0.2.*,2001:db8::1", "base64://!", "str://25")
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"a.one.test:443", true}, {"a.b.one.test:443", false}, {"one.test:443", false},
		{"a.many.test:443", true}, {"A.B.MANY.TEST.:443", true}, {"many.test:443", false},
		{"a.short.test:443", true}, {"ab.short.test:443", false},
		{"192.0.2.9:443", true}, {"[2001:db8::1]:443", true}, {"[2001:db8::2]:443", false},
		{"a.one.test:25", false},
	} {
		if got := domains.Allow(tc.target); got != tc.want {
			t.Errorf("Allow(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
	ips := NewIPFilter("str://192.0.2.0/24,2001:db8::1", "base64://!")
	if !ips.Allow("192.0.2.7:443") || !ips.Allow("[2001:db8::1]:443") || ips.Allow("198.51.100.7:443") {
		t.Error("the configured IP allow list must take precedence over the denied source")
	}
}

func TestRewriter(t *testing.T) {
	r := NewRewriter("str://demo.com:80 192.0.2.10:8080,**.example.com:443 192.0.2.11:443")
	if got := r.Rewrite("demo.com:80"); got != "192.0.2.10:8080" {
		t.Fatalf("Rewrite exact = %q", got)
	}
	if got := r.Rewrite("a.b.example.com:443"); got != "192.0.2.11:443" {
		t.Fatalf("Rewrite wildcard = %q", got)
	}
	if got := r.Rewrite("other.com:80"); got != "other.com:80" {
		t.Fatalf("Rewrite passthrough = %q", got)
	}
}

func TestAccessFilterExactBareDomainVsWildcards(t *testing.T) {
	only := NewAccessFilter("str://a.com,*.taobao.com,**.baidu.com,?.qq.com,192.0.2.*,2001:db8::1", "", "")
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"a.com:443", true},
		{"A.COM.:80", true},
		{"sub.a.com:443", false},
		{"deep.sub.a.com:443", false},
		{"www.taobao.com:443", true},
		{"a.b.taobao.com:443", false},
		{"taobao.com:443", false},
		{"www.baidu.com:443", true},
		{"a.b.baidu.com:443", true},
		{"baidu.com:443", false},
		{"x.qq.com:443", true},
		{"xy.qq.com:443", false},
		{"192.0.2.15:443", true},
		{"[2001:db8::1]:443", true},
		{"[2001:db8::2]:443", false},
	} {
		if got := only.Allow(tc.target); got != tc.want {
			t.Errorf("only.Allow(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}

	stop := NewAccessFilter("", "str://a.com", "")
	if stop.Allow("a.com:443") {
		t.Fatal("stop bare domain should block exact host a.com")
	}
	if !stop.Allow("sub.a.com:443") {
		t.Fatal("stop bare domain should NOT block subdomain sub.a.com")
	}

	// DomainFilter (-b/-d) must retain right-suffix matching for bare entries.
	dom := NewDomainFilter("str://a.com", "str://b.com")
	if got := dom.Decide("sub.a.com:443"); got != DecisionProxy {
		t.Fatalf("DomainFilter blocked suffix = %v, want DecisionProxy", got)
	}
	if got := dom.Decide("sub.b.com:443"); got != DecisionDirect {
		t.Fatalf("DomainFilter direct suffix = %v, want DecisionDirect", got)
	}
}
