package utils

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func NewHTTPClient(timeout time.Duration, proxyURL string) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = 1 << 20
	if proxyURL != "" {
		parsed, err := ParseJumperURL(proxyURL)
		switch {
		case err != nil:
			transport.Proxy = func(*http.Request) (*url.URL, error) {
				return nil, errors.New("invalid callback proxy URL")
			}
		case parsed.Scheme == "ss" || parsed.Scheme == "socks5s":
			transport.Proxy = nil
			transport.DialContext = func(ctx context.Context, _, target string) (net.Conn, error) {
				return DialJumper(ctx, target, parsed, timeout, "", nil)
			}
		default:
			transport.Proxy = http.ProxyURL(parsed)
		}
	}
	return &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: callbackRedirect}
}

// Callback requests carry credentials or connection metadata, including in POST
// bodies. Only the configured origin may receive a redirect of the same method.
func callbackRedirect(next *http.Request, via []*http.Request) error {
	first := via[0]
	if len(via) >= 10 || next.Method != first.Method || next.URL.User != nil ||
		next.URL.Scheme != first.URL.Scheme || !strings.EqualFold(next.URL.Hostname(), first.URL.Hostname()) ||
		effectiveHTTPPort(next.URL) != effectiveHTTPPort(first.URL) {
		return http.ErrUseLastResponse
	}
	return nil
}

func effectiveHTTPPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// Callback URLs can contain API tokens and connection metadata in the query.
func callbackTransportError(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}
