package utils

import (
	"io"
	"net"
	"net/url"
	"strings"
)

type upstreamConn struct {
	net.Conn
	upstream string
}

// httpForwardProxyConn carries the credentials for this hop only. A connection
// already tunneled through an HTTP parent is an ordinary upstreamConn.
type httpForwardProxyConn struct {
	upstreamConn
	authorization    string
	disableProxyHost bool
}

func WithHTTPForwardProxy(conn net.Conn, upstream, authorization string) net.Conn {
	return WithHTTPForwardProxyOptions(conn, upstream, authorization, false)
}

func WithHTTPForwardProxyOptions(conn net.Conn, upstream, authorization string, disableProxyHost bool) net.Conn {
	return &httpForwardProxyConn{
		upstreamConn:     upstreamConn{Conn: conn, upstream: upstreamIdentity(upstream)},
		authorization:    authorization,
		disableProxyHost: disableProxyHost,
	}
}

// WithUpstream records only the selected upstream's scheme and authority.
func WithUpstream(conn net.Conn, upstream string) net.Conn {
	if conn == nil || upstream == "" {
		return conn
	}
	return &upstreamConn{Conn: conn, upstream: upstreamIdentity(upstream)}
}

func upstreamIdentity(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.ContainsAny(raw, "/?#@") && validateUpstreamAddr(raw) == nil {
		return raw
	}
	hasScheme := hasUpstreamScheme(raw)
	if !hasScheme {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || validateUpstreamAddr(u.Host) != nil {
		return ""
	}
	if !hasScheme {
		return u.Host
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

// ConnUpstream returns metadata attached by WithUpstream.
func ConnUpstream(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	if tagged, ok := conn.(interface{ selectedUpstream() string }); ok {
		return tagged.selectedUpstream()
	}
	return ""
}

func (c *upstreamConn) selectedUpstream() string { return c.upstream }

func (c *upstreamConn) CloseWrite() error { return CloseWrite(c.Conn) }

func (c *upstreamConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(c.Conn, r)
}
