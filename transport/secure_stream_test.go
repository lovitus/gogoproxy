package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestStreamListenerPeerIdentity(t *testing.T) {
	cert, key := testWSSCertificate(t)
	otherCert, otherKey := testWSSCertificate(t)
	root := x509.NewCertPool()
	if !root.AppendCertsFromPEM(cert) {
		t.Fatal("invalid server certificate fixture")
	}
	for _, kind := range []string{"h2", "quic", "h2c"} {
		for _, tc := range []struct {
			name              string
			cert, key, ca     []byte
			single, permitted bool
		}{
			{"shared", cert, key, nil, false, true},
			{"different", otherCert, otherKey, nil, false, false},
			{"missing", nil, nil, nil, false, false},
			{"explicit-client-ca", otherCert, otherKey, otherCert, false, true},
			{"one-way", nil, nil, nil, true, true},
		} {
			if kind == "h2c" && !tc.single {
				continue
			}
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				deadline, _ := ctx.Deadline()
				factory, err := NewListener(Options{Type: kind, CertBytes: cert, KeyBytes: key, CABytes: tc.ca, TLSSingle: tc.single})
				if err != nil {
					t.Fatal(err)
				}
				listener, err := factory.Listen(ctx, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				finished := make(chan struct{})
				consumed := make(chan struct{})
				go func() {
					defer close(finished)
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(deadline)
					var msg [1]byte
					if _, err := io.ReadFull(conn, msg[:]); err == nil && msg[0] == 'q' {
						_, _ = conn.Write([]byte{'r'})
					}
					select {
					case <-consumed:
					case <-ctx.Done():
					}
				}()
				defer func() {
					close(consumed)
					_ = listener.Close()
					<-finished
				}()
				client := &tls.Config{RootCAs: root, MinVersion: tls.VersionTLS12}
				if tc.cert != nil {
					pair, err := tls.X509KeyPair(tc.cert, tc.key)
					if err != nil {
						t.Fatal(err)
					}
					client.Certificates = []tls.Certificate{pair}
				}
				err = streamPeerExchange(ctx, kind, listener.Addr().String(), client)
				if tc.permitted {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				var alert *quic.TransportError
				var remote *net.OpError
				if kind == "quic" && errors.As(err, &alert) && alert.Remote && alert.ErrorCode.IsCryptoError() {
					return
				}
				if kind == "h2" && errors.As(err, &remote) && remote.Op == "remote error" {
					return
				}
				t.Fatalf("expected the server to reject the client certificate, got %v", err)
			})
		}
	}
}

func streamPeerExchange(ctx context.Context, kind, address string, config *tls.Config) error {
	deadline, _ := ctx.Deadline()
	var stream io.ReadWriter
	switch kind {
	case "quic":
		config.NextProtos = []string{"goproxy-quic"}
		conn, err := quic.DialAddr(ctx, address, config, nil)
		if err != nil {
			return err
		}
		defer conn.CloseWithError(0, "")
		s, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return err
		}
		_ = s.SetDeadline(deadline)
		stream = s
	case "h2", "h2c":
		var raw net.Conn
		var err error
		connect := H2CConnect
		if kind == "h2" {
			config.NextProtos = []string{"h2"}
			// TLS 1.2 reports a rejected client certificate during DialContext.
			config.MaxVersion = tls.VersionTLS12
			raw, err = (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", address)
			connect = H2Connect
		} else {
			raw, err = (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
		if err != nil {
			return err
		}
		defer raw.Close()
		_ = raw.SetDeadline(deadline)
		s, err := connect(raw, "origin.example:443", "", "")
		if err != nil {
			return err
		}
		defer s.Close()
		stream = s
	}
	if _, err := stream.Write([]byte{'q'}); err != nil {
		return err
	}
	var reply [1]byte
	if _, err := io.ReadFull(stream, reply[:]); err != nil {
		return err
	}
	if reply[0] != 'r' {
		return errors.New("unexpected application reply")
	}
	return nil
}
