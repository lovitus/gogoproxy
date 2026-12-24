package utils

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type UpstreamEndpoint struct {
	Proto      string
	Addr       string
	WSAddr     string
	User       string
	Pass       string
	HasAuth    bool
	Transport  string
	TLS        bool
	TLSSingle  bool
	TLSModeSet bool // The scheme or parent-tls-single explicitly selected a mode.
	Timeout    time.Duration
	CertBytes  []byte
	KeyBytes   []byte
	CABytes    []byte
	RawQuery   url.Values
}

// TransportType selects the carrier used to connect to this parent.
func (ep UpstreamEndpoint) TransportType(fallback string) string {
	switch {
	case ep.Proto == "h2" || ep.Proto == "h2c":
		return ep.Proto
	case ep.Transport != "":
		return ep.Transport
	case ep.TLS:
		return "tls"
	default:
		return fallback
	}
}

// DialAddress retains the route path only for transports that use an HTTP upgrade.
func (ep UpstreamEndpoint) DialAddress(transport string) string {
	if (transport == "ws" || transport == "wss") && ep.WSAddr != "" {
		return ep.WSAddr
	}
	return ep.Addr
}

// IsLuminati reports whether the upstream query requested unsupported Luminati mode.
func (ep UpstreamEndpoint) IsLuminati() bool {
	if ep.RawQuery == nil {
		return false
	}
	v := strings.TrimSpace(ep.RawQuery.Get("luminati"))
	return strings.EqualFold(v, "true") || v == "1"
}

// StreamCipherConfig holds the local cipher settings for WS or TCPS.
type StreamCipherConfig struct {
	Method   string
	Password string
}

type WSCipherConfig = StreamCipherConfig

func (cfg StreamCipherConfig) WithQuery(q url.Values) StreamCipherConfig {
	return cfg.withTransportQuery(q, "ws")
}

func (cfg StreamCipherConfig) WithTCPSQuery(q url.Values) StreamCipherConfig {
	return cfg.withTransportQuery(q, "tcps")
}

func (cfg StreamCipherConfig) withTransportQuery(q url.Values, transport string) StreamCipherConfig {
	if method := q.Get("m"); method != "" {
		cfg.Method = method
	} else if method := q.Get("parent-" + transport + "-method"); method != "" {
		cfg.Method = method
	}
	if password := q.Get("k"); password != "" {
		cfg.Password = password
	} else if password := q.Get("parent-" + transport + "-password"); password != "" {
		cfg.Password = password
	}
	return cfg
}

func SelectUpstream(raw string) string {
	parts := splitUpstreamList(raw)
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 {
		return parts[0]
	}
	weights := make([]int64, len(parts))
	allWeighted := true
	var total int64
	for i, part := range parts {
		_, w := SplitUpstreamWeight(part)
		if w <= 0 {
			allWeighted = false
			break
		}
		if total > math.MaxInt64-int64(w) {
			allWeighted = false
			break
		}
		weights[i] = int64(w)
		total += int64(w)
	}
	if !allWeighted || total <= 0 {
		return parts[rand.Intn(len(parts))]
	}
	n := rand.Int63n(total)
	for i, w := range weights {
		n -= w
		if n < 0 {
			return parts[i]
		}
	}
	return parts[len(parts)-1]
}

func splitUpstreamList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// SplitUpstreamWeight preserves the spelling and order of peer-visible URL
// fields. A malformed query stays intact so endpoint validation can reject it.
func SplitUpstreamWeight(raw string) (string, int) {
	head, fragment, hasFragment := strings.Cut(raw, "#")
	base, query, hasQuery := strings.Cut(head, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return raw, 0
	}
	var weight int
	if hasFragment {
		value, err := url.PathUnescape(fragment)
		if err == nil {
			if n, err := strconv.Atoi(value); err == nil {
				weight = n
				hasFragment = false
			}
		}
	}
	if values.Has("weight") || values.Has("w") {
		value := strings.TrimSpace(values.Get("weight"))
		if value == "" {
			value = strings.TrimSpace(values.Get("w"))
		}
		if value != "" {
			n, err := strconv.Atoi(value)
			weight = 0
			if err == nil {
				weight = n
			}
		}
		var kept []string
		for field := range strings.SplitSeq(query, "&") {
			key, _, _ := strings.Cut(field, "=")
			key, _ = url.QueryUnescape(key) // Already validated by ParseQuery.
			if key != "w" && key != "weight" {
				kept = append(kept, field)
			}
		}
		query = strings.Join(kept, "&")
		hasQuery = len(kept) != 0
	}
	if hasQuery {
		base += "?" + query
	}
	if hasFragment {
		base += "#" + fragment
	}
	return base, weight
}

func ParseUpstreamEndpoint(raw, defaultProto string) (UpstreamEndpoint, error) {
	raw = strings.TrimSpace(raw)
	bare := !hasUpstreamScheme(raw)
	if bare && !strings.ContainsAny(raw, "/?#@") {
		if err := validateUpstreamAddr(raw); err != nil {
			return UpstreamEndpoint{}, err
		}
		return UpstreamEndpoint{Proto: defaultProto, Addr: raw}, nil
	}
	if bare {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return UpstreamEndpoint{}, &url.Error{Op: "parse upstream", Err: errors.New("invalid URL")}
	}
	if err := validateUpstreamAddr(u.Host); err != nil {
		return UpstreamEndpoint{}, err
	}
	if bare && u.User != nil {
		return UpstreamEndpoint{}, errors.New("upstream userinfo requires a URL scheme")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return UpstreamEndpoint{}, errors.New("invalid upstream query encoding")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	ep := UpstreamEndpoint{Proto: u.Scheme, Addr: u.Host, RawQuery: query}
	if u.User != nil {
		ep.HasAuth = true
		ep.User = u.User.Username()
		ep.Pass, _ = u.User.Password()
	}
	switch u.Scheme {
	case "":
		ep.Proto = defaultProto
	case "http":
		ep.Proto = "http"
	case "https", "https2":
		ep.Proto = "http"
		ep.TLS = true
		ep.TLSModeSet = true
		ep.TLSSingle = u.Scheme == "https"
	case "socks", "socks5":
		ep.Proto = "socks"
	case "socks5s", "socks5s2":
		ep.Proto = "socks"
		ep.TLS = true
		ep.TLSModeSet = true
		ep.TLSSingle = u.Scheme == "socks5s"
	case "httpws":
		ep.Proto = "http"
		ep.Transport = "ws"
	case "httpwss":
		ep.Proto = "http"
		ep.Transport = "wss"
	case "socks5ws":
		ep.Proto = "socks"
		ep.Transport = "ws"
	case "socks5wss":
		ep.Proto = "socks"
		ep.Transport = "wss"
	case "httptcps":
		ep.Proto = "http"
		ep.Transport = "tcps"
	case "socks5tcps":
		ep.Proto = "socks"
		ep.Transport = "tcps"
	case "ss", "vmess", "h2c":
	case "h2", "trojan":
		ep.TLS = true
	default:
		return UpstreamEndpoint{}, errors.New("unsupported upstream scheme")
	}
	if err := applyUpstreamQuery(&ep); err != nil {
		return UpstreamEndpoint{}, err
	}
	if ep.Transport == "ws" || ep.Transport == "wss" || ep.Transport == "" {
		// With no explicit transport the service can still select WS via CLI.
		addr, err := WebSocketUpstreamAddress(u)
		if err != nil {
			return UpstreamEndpoint{}, err
		}
		ep.WSAddr = addr
		if ep.Transport == "ws" || ep.Transport == "wss" {
			ep.Addr = addr
		}
	}
	return ep, nil
}

func hasUpstreamScheme(raw string) bool {
	prefix, _, found := strings.Cut(raw, "://")
	return found && !strings.ContainsAny(prefix, ":/?#@")
}

// WebSocketUpstreamAddress builds a dial address with only peer-visible query
// fields. Keep their original order and escaping for path-based WS routing.
func WebSocketUpstreamAddress(u *url.URL) (string, error) {
	if u == nil {
		return "", errors.New("missing WebSocket upstream URL")
	}
	if err := validateUpstreamAddr(u.Host); err != nil {
		return "", err
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return "", errors.New("invalid upstream query encoding")
	}
	path := u.EscapedPath()
	var forwarded []string
	for _, field := range strings.Split(u.RawQuery, "&") {
		if field == "" {
			continue
		}
		rawKey, _, _ := strings.Cut(field, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			return "", errors.New("invalid upstream query encoding")
		}
		switch strings.ToLower(key) {
		case "m", "k", "parent-ws-method", "parent-ws-password", "parent-tcps-method", "parent-tcps-password", "parent-type", "parent-tls-single", "timeout", "ca", "cert", "key", "luminati", "weight", "w":
			// Consumed locally by transport setup or upstream selection.
		default:
			forwarded = append(forwarded, field)
		}
	}
	if len(forwarded) != 0 {
		if path == "" {
			path = "/"
		}
		path += "?" + strings.Join(forwarded, "&")
	}
	return u.Host + path, nil
}

func applyUpstreamQuery(ep *UpstreamEndpoint) error {
	q := ep.RawQuery
	if q == nil {
		return nil
	}
	if transport := strings.TrimSpace(q.Get("parent-type")); transport != "" {
		ep.Transport = transport
		if transport == "tls" {
			ep.TLS = true
		}
	}
	if single := strings.TrimSpace(q.Get("parent-tls-single")); single != "" {
		value, err := strconv.ParseBool(single)
		if err != nil {
			return errors.New("invalid parent-tls-single value")
		}
		ep.TLSSingle = value
		ep.TLSModeSet = true
	}
	if ms := strings.TrimSpace(q.Get("timeout")); ms != "" {
		n, err := strconv.ParseInt(ms, 10, 64)
		if err != nil || n <= 0 || n > math.MaxInt64/int64(time.Millisecond) {
			return errors.New("invalid upstream timeout")
		}
		ep.Timeout = time.Duration(n) * time.Millisecond
	}
	if cert := strings.TrimSpace(q.Get("cert")); cert != "" {
		b, err := decodeUpstreamMaterial(cert, "certificate")
		if err != nil {
			return err
		}
		ep.CertBytes = b
	}
	if key := strings.TrimSpace(q.Get("key")); key != "" {
		b, err := decodeUpstreamMaterial(key, "key")
		if err != nil {
			return err
		}
		ep.KeyBytes = b
	}
	if ca := strings.TrimSpace(q.Get("ca")); ca != "" {
		b, err := decodeUpstreamMaterial(ca, "CA")
		if err != nil {
			return err
		}
		ep.CABytes = b
	}
	return nil
}

func decodeUpstreamMaterial(value, name string) ([]byte, error) {
	const maxMaterialSize = 4 << 20
	if base64.StdEncoding.DecodedLen(len(value)) > maxMaterialSize {
		return nil, fmt.Errorf("upstream %s exceeds %d bytes", name, maxMaterialSize)
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode upstream %s: %w", name, err)
	}
	return b, nil
}

func validateUpstreamAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return &net.AddrError{Err: "invalid upstream address: expected host and port"}
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("upstream address has an empty host")
	}
	if strings.ContainsAny(host, "/?#@ \t\r\n") {
		return errors.New("invalid upstream host")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return errors.New("invalid upstream port")
	}
	return nil
}
