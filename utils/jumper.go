package utils

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"goproxy/ss"
)

const maxJumperResponseHeader = 64 << 10

// ParseParentJumper checks the selected carrier before a service starts any
// listeners or probes. A jumper CONNECT creates a byte stream, not a UDP socket.
func ParseParentJumper(raw, parentType string, parents ...string) (*url.URL, error) {
	return ParseJumperForUpstreams(raw, parentType, parents, nil)
}

// ParseJumperForUpstreams checks each configured parent's effective transport.
// Services that override the URL's protocol can supply their own carrier selection.
func ParseJumperForUpstreams(raw, parentType string, parents []string, carrierFor func(addr, fallback string) (string, error)) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	if carrierFor == nil {
		carrierFor = upstreamJumperCarrier
	}
	validate := func(carrier string) error {
		switch carrier {
		case "", "tcp", "tls", "ws", "wss", "h2", "h2c":
			return nil
		default:
			return fmt.Errorf("--jumper does not support parent transport %q", carrier)
		}
	}
	hasParent := false
	for _, parent := range parents {
		addr, _ := SplitUpstreamWeight(parent)
		if strings.TrimSpace(addr) == "" { // The load balancer also skips empty entries.
			continue
		}
		hasParent = true
		carrier, err := carrierFor(addr, parentType)
		if err != nil {
			return nil, err
		}
		if err := validate(carrier); err != nil {
			return nil, err
		}
	}
	if !hasParent {
		if err := validate(parentType); err != nil {
			return nil, err
		}
	}
	return ParseJumperURL(raw)
}

func upstreamJumperCarrier(addr, fallback string) (string, error) {
	ep, err := ParseUpstreamEndpoint(addr, "")
	if err != nil {
		return "", err
	}
	return ep.TransportType(fallback), nil
}

// ParseJumperURL normalizes proxy endpoints for both data and API traffic.
func ParseJumperURL(jumper string) (*url.URL, error) {
	u, err := url.Parse(jumper)
	if err != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.Fragment != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("invalid jumper URL")
	}
	var defaultPort string
	switch u.Scheme {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	case "socks5", "socks5s", "socks5h":
		defaultPort = "1080"
	case "ss":
		if u.User == nil {
			return nil, fmt.Errorf("SS jumper requires a cipher method and password")
		}
		password, ok := u.User.Password()
		if !ok || password == "" || !ss.Supported(u.User.Username()) {
			return nil, fmt.Errorf("invalid SS jumper cipher or password")
		}
		defaultPort = "1080"
	default:
		return nil, fmt.Errorf("unsupported jumper scheme %q", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = defaultPort
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	if portNumber, err := strconv.ParseUint(port, 10, 16); err != nil || portNumber == 0 {
		return nil, fmt.Errorf("invalid jumper port")
	}
	return u, nil
}

// DialJumper opens a TCP stream to target through the configured proxy.
func DialJumper(ctx context.Context, target string, u *url.URL, timeout time.Duration, localIP string, resolver *DNSResolver) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateJumperTarget(target); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := DialJumperEndpoint(ctx, u, timeout, localIP, resolver)
	if err != nil {
		return nil, err
	}
	baseConn := conn
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = baseConn.Close() })
	defer stopCancel()
	switch u.Scheme {
	case "http", "https":
		connected, err := ConnectHTTPProxy(conn, target, u.User, maxJumperResponseHeader)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = connected
	case "socks5", "socks5s", "socks5h":
		if err := socks5JumperConnect(conn, target, u); err != nil {
			conn.Close()
			return nil, err
		}
	case "ss":
		if u.User == nil {
			conn.Close()
			return nil, fmt.Errorf("ss jumper requires method:password")
		}
		method := u.User.Username()
		pass, _ := u.User.Password()
		spec, err := ss.NewCipherSpec(method, pass)
		if err != nil {
			conn.Close()
			return nil, err
		}
		ssConn, err := ss.WrapClientConn(conn, spec)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if err := ss.WriteAddr(ssConn, target); err != nil {
			ssConn.Close()
			return nil, err
		}
		conn = ssConn
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported jumper scheme %q", u.Scheme)
	}
	if !stopCancel() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear jumper handshake deadline: %w", err)
	}
	return conn, nil
}

// DialJumperEndpoint opens the first hop for either CONNECT or UDP ASSOCIATE.
// TLS authenticates the configured hostname even when custom DNS selected an IP.
func DialJumperEndpoint(ctx context.Context, u *url.URL, timeout time.Duration, localIP string, resolver *DNSResolver) (net.Conn, error) {
	addr, err := resolver.ResolveAddrFrom(ctx, u.Host, localIP)
	if err != nil {
		return nil, err
	}
	conn, err := DialTCPFrom(ctx, addr, localIP, timeout)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "https" || u.Scheme == "socks5s" {
		secure := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return secure, nil
	}
	return conn, nil
}

func validateJumperTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid jumper target %q: %w", target, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("jumper target has an empty host")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("invalid jumper target port %q", port)
	}
	return nil
}

// ConnectHTTPProxy opens a CONNECT tunnel and retains any reply bytes buffered
// beyond the final HTTP headers. The caller owns the connection on error.
func ConnectHTTPProxy(conn net.Conn, target string, user *url.Userinfo, headerLimit int) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if user != nil {
		pass, _ := user.Password()
		if len(user.Username())+len(pass) > 8<<10 {
			return nil, fmt.Errorf("HTTP proxy credentials are too long")
		}
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	buffered := bufio.NewReader(conn)
	if err := ReadConnectReply(buffered, headerLimit); err != nil {
		return nil, fmt.Errorf("HTTP proxy: %w", err)
	}
	return &ReaderConn{Conn: conn, Reader: buffered}, nil
}

func socks5JumperConnect(conn net.Conn, target string, u *url.URL) error {
	methods := []byte{0x00}
	if u.User != nil {
		methods = append(methods, 0x02)
	}
	if err := WriteFull(conn, append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("invalid socks5 jumper version %d", resp[0])
	}
	if resp[1] == 0xff {
		return fmt.Errorf("socks5 jumper rejected auth methods")
	}
	if resp[1] == 0x02 {
		if u.User == nil {
			return fmt.Errorf("socks5 jumper selected unoffered username/password authentication")
		}
		if err := socks5UserPassAuth(conn, u); err != nil {
			return err
		}
	} else if resp[1] != 0x00 {
		return fmt.Errorf("socks5 jumper selected unsupported auth method %d", resp[1])
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return err
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("target host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(port64))
	req = append(req, portBuf...)
	if err := WriteFull(conn, req); err != nil {
		return err
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[2] != 0x00 {
		return fmt.Errorf("invalid socks5 jumper response header")
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 jumper returned %d", hdr[1])
	}
	if err := drainSocks5Addr(conn, hdr[3]); err != nil {
		return err
	}
	_, err = io.ReadFull(conn, make([]byte, 2))
	return err
}

func socks5UserPassAuth(conn net.Conn, u *url.URL) error {
	pass, _ := u.User.Password()
	user := u.User.Username()
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("socks5 jumper credentials too long")
	}
	req := []byte{0x01, byte(len(user))}
	req = append(req, []byte(user)...)
	req = append(req, byte(len(pass)))
	req = append(req, []byte(pass)...)
	if err := WriteFull(conn, req); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("invalid socks5 username/password auth version %d", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5 jumper auth failed")
	}
	return nil
}

func drainSocks5Addr(r io.Reader, atyp byte) error {
	switch atyp {
	case 0x01:
		_, err := io.ReadFull(r, make([]byte, 4))
		return err
	case 0x04:
		_, err := io.ReadFull(r, make([]byte, 16))
		return err
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return err
		}
		if l[0] == 0 {
			return fmt.Errorf("empty socks5 address")
		}
		_, err := io.ReadFull(r, make([]byte, int(l[0])))
		return err
	default:
		return fmt.Errorf("unknown socks5 atyp %d", atyp)
	}
}
