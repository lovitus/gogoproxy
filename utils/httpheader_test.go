package utils

import (
	"io"
	"net/http"
	"net/url"
	"strings"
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

func TestBufferedProxyRequestSize(t *testing.T) {
	t.Run("custom-size-and-tunnel-payload", func(t *testing.T) {
		raw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nhello-tunnel"
		br, err := BufferedProxyRequestSize(strings.NewReader(raw), ProxyHeaderLimit, 8192)
		if err != nil {
			t.Fatal(err)
		}
		if br.Size() < 8192 {
			t.Fatalf("reader buffer size = %d, want >= 8192", br.Size())
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			t.Fatal(err)
		}
		if req.Method != http.MethodConnect || req.Host != "example.com:443" {
			t.Fatalf("parsed request = %s %q", req.Method, req.Host)
		}
		if br.Buffered() != len("hello-tunnel") {
			t.Fatalf("remaining buffered = %d, want %d", br.Buffered(), len("hello-tunnel"))
		}
		rest, err := io.ReadAll(br)
		if err != nil || string(rest) != "hello-tunnel" {
			t.Fatalf("tunnel payload = %q, err = %v", rest, err)
		}
	})

	t.Run("small-size-falls-back-to-4096", func(t *testing.T) {
		raw := "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n"
		br, err := BufferedProxyRequestSize(strings.NewReader(raw), ProxyHeaderLimit, 16)
		if err != nil {
			t.Fatal(err)
		}
		if br.Size() < 4096 {
			t.Fatalf("fallback buffer size = %d, want >= 4096", br.Size())
		}
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodGet {
			t.Fatalf("parsed request = %v, err = %v", req, err)
		}
	})

	t.Run("headers-larger-than-bufsize-preserve-body", func(t *testing.T) {
		raw := "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nX-Pad: " + strings.Repeat("a", 120) + "\r\nContent-Length: 4\r\n\r\nbody"
		br, err := BufferedProxyRequestSize(strings.NewReader(raw), ProxyHeaderLimit, 64)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != "body" {
			t.Fatalf("body = %q, err = %v", body, err)
		}
	})

	t.Run("oversize-rejected", func(t *testing.T) {
		raw := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Big: 1234567890\r\n\r\n"
		if _, err := BufferedProxyRequestSize(strings.NewReader(raw), 32, 64); err == nil {
			t.Fatal("accepted oversized HTTP headers")
		}
	})
}
