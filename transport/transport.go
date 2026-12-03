// Package transport provides transport-layer abstractions for proxy services.
// Supported transports: tcp, tcps, tls, kcp, ssh, ws, wss, h2c, h2 and quic.
// Wrappers: encrypt (AES256), compress (snappy).
package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"time"

	"goproxy/utils"
)

// Options configures a transport.
type Options struct {
	Type string // tcp | tls | kcp | ssh | ws

	// TLS
	CertFile  string
	KeyFile   string
	CertBytes []byte
	KeyBytes  []byte
	CABytes   []byte
	TLSSingle bool
	// HTTP2Proxy leaves the destination CONNECT and its status to the proxy service.
	HTTP2Proxy bool
	// ListenerPacket is an already bound UDP socket for a KCP or QUIC listener.
	// Its caller owns the socket and closes it after closing the listener.
	ListenerPacket net.PacketConn

	// KCP
	KCPKey    string
	KCPConfig *KCPConfig
	KCPSessions *KCPSessionPool

	// SSH
	SSHHost string
	SSHPort string
	SSHUser string
	SSHPass string
	SSHKey  string
	SSHKeyPassphrase string
	// SSHKnownHosts overrides the default ~/.ssh/known_hosts trust store.
	SSHKnownHosts string
	// SSHHostKeySHA256 pins an OpenSSH SHA256 host-key fingerprint.
	SSHHostKeySHA256 string

	// WS
	WSCipher utils.WSCipherConfig
	WSPath string
	WSTLS  bool

	TCPSCipher utils.StreamCipherConfig

	// Wrappers
	Compress   bool
	EncryptKey string

	// Outbound dialing
	LocalIP      string
	Jumper       string
	DNSAddresses []string
	DNSTTL       time.Duration
	DNSInterface string
	Resolver     *utils.DNSResolver

	Timeout time.Duration
}

func (opts Options) dnsResolver() *utils.DNSResolver {
	if opts.Resolver != nil {
		return opts.Resolver
	}
	return utils.NewDNSResolverInterface(opts.DNSAddresses, opts.DNSTTL, opts.DNSInterface)
}

// WithUpstream applies the same per-parent settings to active checks and
// application connections. Certificate and key references are independent.
func (opts Options) WithUpstream(ep utils.UpstreamEndpoint) Options {
	opts.Type = ep.TransportType(opts.Type)
	opts.WSCipher = opts.WSCipher.WithQuery(ep.RawQuery)
	if opts.Type == "tcps" {
		opts.TCPSCipher = opts.TCPSCipher.WithTCPSQuery(ep.RawQuery)
	}
	if ep.TLSModeSet || ep.TLSSingle {
		opts.TLSSingle = ep.TLSSingle
	}
	if ep.CertBytes != nil {
		opts.CertBytes = ep.CertBytes
	}
	if ep.KeyBytes != nil {
		opts.KeyBytes = ep.KeyBytes
	}
	if ep.CABytes != nil {
		opts.CABytes = ep.CABytes
	}
	if ep.Timeout > 0 {
		opts.Timeout = ep.Timeout
	}
	return opts
}

// UsesHTTP2Proxy selects a standard destination CONNECT. Byte-stream wrappers
// run inside a carrier stream so that framing is independent of TLS and HTTP/2.
func (opts Options) UsesHTTP2Proxy() bool {
	return opts.HTTP2Proxy && (opts.Type == "h2" || opts.Type == "h2c") && !opts.Compress && opts.EncryptKey == ""
}

// Dialer can open outbound connections.
type Dialer interface {
	Dial(ctx context.Context, addr string) (net.Conn, error)
}

// Listener can accept inbound connections.
type Listener interface {
	Listen(ctx context.Context, addr string) (net.Listener, error)
}

// NewDialer returns a Dialer for the given options.
func NewDialer(opts Options) (Dialer, error) {
	jumper, err := utils.ParseParentJumper(opts.Jumper, opts.Type)
	if err != nil {
		return nil, err
	}
	opts.Resolver = opts.dnsResolver()
	tcp := &tcpDialer{
		timeout: opts.Timeout, localIP: opts.LocalIP, jumper: jumper, resolver: opts.Resolver,
	}
	var base Dialer
	switch opts.Type {
	case "tcp", "", "h2c":
		base = tcp
	case "tcps":
		spec, err := proxyStreamCipher(opts.TCPSCipher, "TCPS")
		if err != nil {
			return nil, err
		}
		base = &encryptDialer{inner: tcp, spec: *spec}
	case "tls", "h2":
		base, err = newTLSDialer(opts, tcp)
		if err != nil {
			return nil, err
		}
	case "kcp":
		base, err = newKCPDialer(opts)
		if err != nil {
			return nil, err
		}
	case "ssh":
		base, err = newSSHDialer(opts, tcp)
		if err != nil {
			return nil, err
		}
	case "ws", "wss":
		base, err = newWSDialer(opts, tcp)
		if err != nil {
			return nil, err
		}
	case "quic":
		base, err = newQUICDialer(opts)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown transport type: %s", opts.Type)
	}
	if (opts.Type == "h2" || opts.Type == "h2c") && !opts.UsesHTTP2Proxy() {
		base = &h2StreamDialer{inner: base, tls: opts.Type == "h2", timeout: transportTimeout(opts.Timeout)}
	}
	if opts.Compress {
		base = &compressDialer{inner: base}
	}
	if opts.EncryptKey != "" {
		base = &encryptDialer{inner: base, spec: conncryptSpec(opts.EncryptKey)}
	}
	return base, nil
}

// NewListener returns a Listener for the given options.
func NewListener(opts Options) (Listener, error) {
	var base Listener
	var err error
	switch opts.Type {
	case "tcp", "":
		base = &tcpListener{}
	case "tcps":
		spec, err := proxyStreamCipher(opts.TCPSCipher, "TCPS")
		if err != nil {
			return nil, err
		}
		base = &encryptListener{inner: &tcpListener{}, spec: *spec}
	case "tls":
		base, err = newTLSListener(opts)
		if err != nil {
			return nil, err
		}
	case "kcp":
		base, err = newKCPListener(opts)
		if err != nil {
			return nil, err
		}
	case "ws", "wss":
		base, err = newWSListener(opts)
		if err != nil {
			return nil, err
		}
	case "h2c", "h2":
		base = &h2ListenerFactory{opts: opts}
	case "quic":
		base, err = newQUICListener(opts)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown listener transport type: %s", opts.Type)
	}
	if opts.Compress {
		base = &compressListener{inner: base}
	}
	if opts.EncryptKey != "" {
		base = &encryptListener{inner: base, spec: conncryptSpec(opts.EncryptKey)}
	}
	return base, nil
}

func transportTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 10 * time.Second
	}
	return timeout
}

// LoadTLSConfig loads TLS config from cert/key files or bytes.
func LoadTLSConfig(certFile, keyFile string, certBytes, keyBytes []byte) (*tls.Config, error) {
	cert, err := utils.LoadCertificatePair(certFile, keyFile, certBytes, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("load key pair: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// tcpDialer is the basic TCP dialer.
type tcpDialer struct {
	timeout  time.Duration
	localIP  string
	jumper   *url.URL
	resolver *utils.DNSResolver
}

func (d *tcpDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := transportTimeout(d.timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if d.jumper != nil {
		return utils.DialJumper(ctx, addr, d.jumper, timeout, d.localIP, d.resolver)
	}
	if d.resolver != nil {
		resolved, err := d.resolver.ResolveAddrFrom(ctx, addr, d.localIP)
		if err != nil {
			return nil, err
		}
		addr = resolved
	}
	return utils.DialTCPFrom(ctx, addr, d.localIP, timeout)
}

// tcpListener is the basic TCP listener.
type tcpListener struct{}

func (l *tcpListener) Listen(_ context.Context, addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
