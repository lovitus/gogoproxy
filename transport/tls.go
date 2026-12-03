package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

type tlsDialer struct {
	cfg              *tls.Config
	handshakeTimeout time.Duration
	dialer           interface {
		Dial(_ context.Context, addr string) (net.Conn, error)
	}
}

func newTLSDialer(opts Options, base Dialer) (Dialer, error) {
	cfg, err := LoadTLSClientConfig(opts.CertFile, opts.KeyFile, opts.CertBytes, opts.KeyBytes, opts.TLSSingle, opts.CABytes)
	if err != nil {
		return nil, err
	}
	if opts.Type == "h2" {
		cfg.NextProtos = []string{"h2"}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &tlsDialer{cfg: cfg, handshakeTimeout: timeout, dialer: base}, nil
}

func (d *tlsDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := d.dialer.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	cfg := d.cfg.Clone()
	if !cfg.InsecureSkipVerify && cfg.ServerName == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			cfg.ServerName = host
		}
	}
	tlsConn := tls.Client(conn, cfg)
	handshakeCtx, cancel := context.WithTimeout(ctx, d.handshakeTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

type tlsListener struct {
	cfg *tls.Config
}

func newTLSListener(opts Options) (Listener, error) {
	cfg, err := proxyServerTLSConfig(opts)
	if err != nil {
		return nil, err
	}
	return &tlsListener{cfg: cfg}, nil
}

func proxyServerTLSConfig(opts Options) (*tls.Config, error) {
	cfg, err := LoadTLSConfig(opts.CertFile, opts.KeyFile, opts.CertBytes, opts.KeyBytes)
	if err != nil || opts.TLSSingle {
		return cfg, err
	}
	roots := x509.NewCertPool()
	if len(opts.CABytes) > 0 {
		if !roots.AppendCertsFromPEM(opts.CABytes) {
			return nil, fmt.Errorf("invalid proxy client CA certificate")
		}
		cfg.ClientCAs = roots
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		return cfg, nil
	}
	anchor, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	roots.AddCert(anchor)
	// A shared signed leaf may be its own trust anchor but its issuer has
	// a different name. Leave acceptable CA names empty on the wire so a
	// standard TLS client can present it. Verify the chain on every handshake.
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("missing proxy client certificate")
		}
		chain := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			chain.AddCert(cert)
		}
		_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		return err
	}
	return cfg, nil
}

func (l *tlsListener) Listen(_ context.Context, addr string) (net.Listener, error) {
	inner, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(inner, l.cfg), nil
}

func LoadTLSClientConfig(certFile, keyFile string, certBytes, keyBytes []byte, single bool, caData ...[]byte) (*tls.Config, error) {
	var caBytes []byte
	if len(caData) > 0 {
		caBytes = caData[0]
	}
	if len(caBytes) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("load CA certificate")
		}
		cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		if !single && (len(certBytes) > 0 || certFile != "") {
			clientCfg, err := LoadTLSConfig(certFile, keyFile, certBytes, keyBytes)
			if err != nil {
				return nil, err
			}
			cfg.Certificates = clientCfg.Certificates
		}
		return cfg, nil
	}
	if single {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	loaded, err := LoadTLSConfig(certFile, keyFile, certBytes, keyBytes)
	if err != nil {
		return nil, err
	}
	pins := make(map[[sha256.Size]byte]struct{})
	for _, chain := range loaded.Certificates {
		if len(chain.Certificate) > 0 {
			pins[sha256.Sum256(chain.Certificate[0])] = struct{}{}
		}
	}
	return &tls.Config{
		Certificates:       loaded.Certificates,
		InsecureSkipVerify: true, // Verification below pins the configured certificate without requiring a DNS SAN.
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("TLS peer did not provide a certificate")
			}
			if _, ok := pins[sha256.Sum256(rawCerts[0])]; !ok {
				return fmt.Errorf("TLS peer certificate does not match configured certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse TLS peer certificate: %w", err)
			}
			now := time.Now()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return fmt.Errorf("TLS peer certificate is not currently valid")
			}
			return nil
		},
	}, nil
}
