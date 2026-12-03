package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
	"time"
)

func TestTLSSingleDialerDoesNotRequireClientCertificate(t *testing.T) {
	if _, err := NewDialer(Options{Type: "tls", TLSSingle: true}); err != nil {
		t.Fatalf("single TLS dialer should not require cert/key: %v", err)
	}
}

func TestTLSListenerChecksClientIdentity(t *testing.T) {
	cert, key := testWSSCertificate(t)
	otherCert, otherKey := testWSSCertificate(t)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid test certificate")
	}
	for _, tc := range []struct {
		name string
		single, allowed bool
		clientCert, clientKey []byte
	}{
		{"shared-certificate", false, true, cert, key},
		{"different-certificate", false, false, otherCert, otherKey},
		{"missing-certificate", false, false, nil, nil},
		{"one-way", true, true, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			factory, err := NewListener(Options{Type: "tls", CertBytes: cert, KeyBytes: key, TLSSingle: tc.single})
			if err != nil {
				t.Fatal(err)
			}
			ln, err := factory.Listen(ctx, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			if tc.clientCert != nil {
				kp, err := tls.X509KeyPair(tc.clientCert, tc.clientKey)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Certificates = []tls.Certificate{kp}
			}
			delivered := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					defer c.Close()
					end, _ := ctx.Deadline()
					_ = c.SetDeadline(end)
					_, err = io.ReadFull(c, make([]byte, 1))
				}
				delivered <- err
			}()
			dialer := &tls.Dialer{Config: cfg, NetDialer: &net.Dialer{}}
			c, clientErr := dialer.DialContext(ctx, "tcp", ln.Addr().String())
			if clientErr == nil {
				_, clientErr = c.Write([]byte{'x'})
				c.Close()
			}
			select {
			case err := <-delivered:
				if (err == nil) != tc.allowed || tc.allowed && clientErr != nil || ctx.Err() != nil {
					t.Fatalf("allowed %v, client %v, server %v", tc.allowed, clientErr, err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestTLSMutualDialerRequiresCertificate(t *testing.T) {
	if _, err := NewDialer(Options{Type: "tls", CertFile: "missing.crt", KeyFile: "missing.key"}); err == nil {
		t.Fatal("mutual TLS dialer should require cert/key")
	}
}

func TestTLSConfiguredCertificatePin(t *testing.T) {
	certPEM, keyPEM := testWSSCertificate(t)
	listenerFactory, err := NewListener(Options{Type: "tls", CertBytes: certPEM, KeyBytes: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenerFactory.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_, err = io.CopyN(conn, conn, 4)
		serverErr <- err
	}()
	dialer, err := NewDialer(Options{Type: "tls", CertBytes: certPEM, KeyBytes: keyPEM, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestTLSRejectsDifferentConfiguredCertificate(t *testing.T) {
	serverCert, serverKey := testWSSCertificate(t)
	clientCert, clientKey := testWSSCertificate(t)
	listenerFactory, err := NewListener(Options{Type: "tls", CertBytes: serverCert, KeyBytes: serverKey})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenerFactory.Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			_, _ = conn.Read(make([]byte, 1))
			_ = conn.Close()
		}
		close(serverDone)
	}()
	dialer, err := NewDialer(Options{Type: "tls", CertBytes: clientCert, KeyBytes: clientKey, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := dialer.Dial(context.Background(), ln.Addr().String()); err == nil {
		_ = conn.Close()
		t.Fatal("TLS dial unexpectedly accepted a different configured certificate")
	}
	<-serverDone
}
