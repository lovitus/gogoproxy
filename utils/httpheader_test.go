package utils

import (
	"net/http"
	"net/url"
	"testing"
)

func TestRequestTargetMatchesAuthAPIDocumentation(t *testing.T) {
	cases := []struct {
		req  *http.Request
		want string
	}{
		{req: &http.Request{Method: http.MethodGet, Host: "example.com", URL: &url.URL{Path: "/a", RawQuery: "x=1"}}, want: "http://example.com/a?x=1"},
		{req: &http.Request{Method: http.MethodGet, Host: "example.com", URL: &url.URL{Scheme: "https", Host: "example.com", Path: "/b"}}, want: "https://example.com/b"},
		{req: &http.Request{Method: http.MethodConnect, Host: "example.com", URL: &url.URL{Host: "example.com"}}, want: "example.com:443"},
		{req: &http.Request{Method: http.MethodConnect, Host: "example.com:8443"}, want: "example.com:8443"},
		{req: &http.Request{Method: http.MethodConnect, Host: "[::1]"}, want: "[::1]:443"},
		{req: &http.Request{Method: http.MethodConnect, Host: "[fe80::1%en0]:8443"}, want: "[fe80::1%en0]:8443"},
	}
	for _, tc := range cases {
		addr, err := HTTPProxyTarget(tc.req)
		if err != nil {
			t.Fatal(err)
		}
		if got := HTTPAuthTarget(tc.req, addr); got != tc.want {
			t.Fatalf("HTTPAuthTarget() = %q, want %q", got, tc.want)
		}
	}
}
