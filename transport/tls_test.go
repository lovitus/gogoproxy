package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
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

func testSignedLeafPair(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, cn string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestTLSCustomCAVerification(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "custom-test-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	serverCert, serverKey := testSignedLeafPair(t, caCert, caKey, 2, "127.0.0.1")
	clientCert, clientKey := testSignedLeafPair(t, caCert, caKey, 3, "client.test")
	unrelatedCert, unrelatedKey := testWSSCertificate(t)

	for _, kind := range []string{"tls", "wss", "quic"} {
		for _, tc := range []struct {
			name          string
			serverC, srvK []byte
			serverCA      []byte
			serverSingle  bool
			clientC, cliK []byte
			clientCA      []byte
			clientSingle  bool
			wantOK        bool
		}{
			{"one-way-ca-signed-server", serverCert, serverKey, nil, true, nil, nil, caPEM, true, true},
			{"one-way-unrelated-server", unrelatedCert, unrelatedKey, nil, true, nil, nil, caPEM, true, false},
			{"mutual-ca-signed-both", serverCert, serverKey, caPEM, false, clientCert, clientKey, caPEM, false, true},
			{"mutual-unrelated-client", serverCert, serverKey, caPEM, false, unrelatedCert, unrelatedKey, caPEM, false, false},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				lner, err := NewListener(Options{
					Type: kind, CertBytes: tc.serverC, KeyBytes: tc.srvK, CABytes: tc.serverCA, TLSSingle: tc.serverSingle,
				})
				if err != nil {
					t.Fatal(err)
				}
				ln, err := lner.Listen(ctx, "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()

				serverErr := make(chan error, 1)
				go func() {
					c, err := ln.Accept()
					if err != nil {
						serverErr <- err
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					_, err = io.CopyN(c, c, 2)
					serverErr <- err
				}()

				dialer, err := NewDialer(Options{
					Type: kind, CertBytes: tc.clientC, KeyBytes: tc.cliK, CABytes: tc.clientCA, TLSSingle: tc.clientSingle, Timeout: 3 * time.Second,
				})
				if err != nil {
					t.Fatal(err)
				}
				conn, dialErr := dialer.Dial(ctx, ln.Addr().String())
				if dialErr == nil {
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					if _, err := conn.Write([]byte("ok")); err != nil {
						dialErr = err
					} else {
						buf := make([]byte, 2)
						if _, err := io.ReadFull(conn, buf); err != nil {
							dialErr = err
						}
					}
					_ = conn.Close()
				}
				// Ensure server goroutine exits even when handshake fails before Accept returns a conn.
				_ = ln.Close()
				srvErr := <-serverErr
				if tc.wantOK {
					if dialErr != nil || srvErr != nil {
						t.Fatalf("expected custom CA %s handshake to succeed: client=%v server=%v", kind, dialErr, srvErr)
					}
				} else if dialErr == nil && srvErr == nil {
					t.Fatalf("expected custom CA %s handshake to reject unrelated certificate", kind)
				}
			})
		}
	}
}
