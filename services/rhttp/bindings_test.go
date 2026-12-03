package rhttp

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPSBindingsSelectTheirOwnCertificateAndRoute(t *testing.T) {
	origin := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.RequestURI())
	})
	defer origin.Close()
	dir := t.TempDir()
	var addresses [2]string
	var guards [2]net.Listener
	var roots [2]*x509.CertPool
	var config strings.Builder
	for i := range addresses {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		guards[i], addresses[i] = ln, ln.Addr().String()
		cert, key := testCertificatePEM(t)
		roots[i] = x509.NewCertPool()
		if !roots[i].AppendCertsFromPEM(cert) {
			t.Fatal("invalid test certificate")
		}
		certRef := filepath.Join(dir, fmt.Sprintf("%d.crt", i))
		if err := os.WriteFile(certRef, cert, 0600); err != nil {
			t.Fatal(err)
		}
		bind := "https://" + addresses[i] + "/"
		fmt.Fprintf(&config, `
[[host]]
bind = %q
bind-alias = [%q]
tlscert = %q
tlskey = %q
target = "http://origin.test/site%d/"
upstream = %q
`, bind, bind+" localhost:"+fmt.Sprint(ln.Addr().(*net.TCPAddr).Port),
			certRef, "base64://"+base64.StdEncoding.EncodeToString(key), i, origin.Addr)
	}
	file := filepath.Join(dir, "rhttp.toml")
	if err := os.WriteFile(file, []byte(config.String()), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{ConfigFile: file, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, guard := range guards {
		if err := guard.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i, addr := range addresses {
		for _, name := range []string{"localhost", "127.0.0.1"} {
			t.Run(fmt.Sprintf("listener%d/%s", i, name), func(t *testing.T) {
				// A DNS name sends SNI. An IP literal verifies the certificate without SNI.
				client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: roots[i], ServerName: name, MinVersion: tls.VersionTLS12},
				}}
				defer client.CloseIdleConnections()
				for j, authority := range addresses {
					req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/item?q=a", nil)
					if err != nil {
						t.Fatal(err)
					}
					req.Host = authority
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					if i == j {
						if resp.StatusCode != http.StatusOK || string(body) != fmt.Sprintf("/site%d/item?q=a", i) {
							t.Fatalf("bound route returned %d %q", resp.StatusCode, body)
						}
					} else if resp.StatusCode != http.StatusBadRequest {
						t.Fatalf("route on other listener returned %d", resp.StatusCode)
					}
				}
			})
		}
	}
}
