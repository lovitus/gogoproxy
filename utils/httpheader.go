package utils

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

const ProxyHeaderLimit = 1 << 20
const ProxyAuthChallenge = `Basic realm="proxy"`

// WriteProxyStatus uses HTTP/2 headers when the accepted stream owns a CONNECT
// request. HTTP/1 clients receive the corresponding response on the socket.
func WriteProxyStatus(w io.Writer, code int) error {
	if stream, ok := w.(interface{ WriteProxyStatus(int) error }); ok {
		return stream.WriteProxyStatus(code)
	}
	status := http.StatusText(code)
	headers := "Content-Length: 0\r\n"
	switch code {
	case http.StatusOK:
		status, headers = "Connection Established", ""
	case http.StatusProxyAuthRequired:
		headers = "Proxy-Authenticate: " + ProxyAuthChallenge + "\r\n" + headers
	case http.StatusBadRequest:
		headers += "Connection: close\r\n"
	}
	_, err := fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n%s\r\n", code, status, headers)
	return err
}

// HTTPProxyTarget returns the explicit host and port used for access policy and dialing.
func HTTPProxyTarget(req *http.Request) (string, error) {
	if req == nil {
		return "", errors.New("nil HTTP request")
	}
	authority := req.Host
	if authority == "" && req.URL != nil {
		authority = req.URL.Host
	}
	port := 80
	if req.Method == http.MethodConnect || req.URL != nil && strings.EqualFold(req.URL.Scheme, "https") {
		port = 443
	}
	return NormalizeHTTPAuthority(authority, port)
}

// HTTPAuthTarget preserves the documented URL for HTTP requests and the dial
// address for CONNECT. The caller has already validated the target authority.
func HTTPAuthTarget(req *http.Request, target string) string {
	if req.Method == http.MethodConnect || req.URL == nil {
		return target
	}
	u := *req.URL
	if !u.IsAbs() {
		u.Scheme = "http"
		if req.Host != "" {
			u.Host = req.Host
		}
	}
	return u.String()
}

// NormalizeHTTPAuthority accepts IPv6 literals with or without a default port.
// A zero default requires an explicit port, as used in upstream CONNECT requests.
func NormalizeHTTPAuthority(authority string, defaultPort int) (string, error) {
	if strings.ContainsAny(authority, "/\\@?#") || strings.IndexFunc(authority, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return "", errors.New("invalid HTTP authority")
	}
	host, portText, err := net.SplitHostPort(authority)
	if err != nil {
		if defaultPort == 0 {
			return "", errors.New("missing or invalid port in HTTP authority")
		}
		host = authority
		if inner, ok := strings.CutPrefix(host, "["); ok && strings.HasSuffix(inner, "]") {
			host = strings.TrimSuffix(inner, "]")
		}
		portText = strconv.Itoa(defaultPort)
	}
	if host == "" || len(host) > 255 || strings.ContainsAny(host, "[]") {
		return "", errors.New("invalid HTTP authority host")
	}
	if strings.HasPrefix(authority, "[") || strings.Contains(host, ":") {
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() {
			return "", errors.New("invalid IPv6 literal in HTTP authority")
		}
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid HTTP authority port %q", portText)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func readHTTPHead(r *bufio.Reader, limit int) ([]byte, error) {
	var head []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > limit-len(head) {
			return nil, errors.New("HTTP headers exceed configured limit")
		}
		head = append(head, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !bytes.HasSuffix(head, []byte("\r\n")) {
			return nil, errors.New("invalid HTTP header line ending")
		}
		if bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			return head, nil
		}
	}
}

// BufferedProxyRequest checks framing before net/http canonicalizes fields.
// Its reader retains the body and any optimistic tunnel bytes.
func BufferedProxyRequest(r io.Reader, limit int) (*bufio.Reader, error) {
	return BufferedProxyRequestSize(r, limit, 4096)
}

// BufferedProxyRequestSize checks HTTP request framing using a bufio.Reader of
// at least bufSize bytes (values below 64 fall back to 4096).
func BufferedProxyRequestSize(r io.Reader, limit, bufSize int) (*bufio.Reader, error) {
	if bufSize < 64 {
		bufSize = 4096
	}
	br := bufio.NewReaderSize(r, bufSize)
	head, err := readHTTPHead(br, limit)
	if err != nil {
		return nil, err
	}
	if err := validateHTTPHostHead(head); err != nil {
		return nil, err
	}
	if n := br.Buffered(); n > 0 {
		extra, _ := br.Peek(n)
		head = append(head, extra...)
		_, _ = br.Discard(n)
	}
	if origBR, ok := r.(*bufio.Reader); ok && origBR != br {
		if n := origBR.Buffered(); n > 0 {
			extra, _ := origBR.Peek(n)
			head = append(head, extra...)
			_, _ = origBR.Discard(n)
		}
	}
	out := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(head), r), max(bufSize, len(head)))
	_, _ = out.Peek(len(head))
	return out, nil
}

// ReadConnectReply stops at the final HTTP header boundary. The caller reads
// tunnel bytes from the same br, even if the parent wrote them with its 2xx.
func ReadConnectReply(br *bufio.Reader, limit int) error {
	for {
		head, err := readHTTPHead(br, limit)
		if err != nil {
			return fmt.Errorf("read upstream CONNECT response: %w", err)
		}
		limit -= len(head)
		resp, err := readHTTPHostResponse(bufio.NewReader(bytes.NewReader(head)), head, http.MethodConnect)
		if err != nil {
			return fmt.Errorf("parse upstream CONNECT response: %w", err)
		}
		switch {
		case resp.ProtoMajor != 1:
			return errors.New("invalid upstream CONNECT response version")
		case resp.StatusCode/100 == 2:
			return nil
		case resp.StatusCode/100 == 1 && resp.StatusCode != http.StatusSwitchingProtocols:
			continue
		default:
			return fmt.Errorf("upstream CONNECT returned %d", resp.StatusCode)
		}
	}
}
