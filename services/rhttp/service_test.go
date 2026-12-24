package rhttp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRHTTPTOMLRouteProxy(t *testing.T) {
	backend := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "target.test" {
			t.Errorf("Host = %q", r.Host)
		}
		if r.URL.Path != "/base/github/repo" {
			t.Errorf("path = %q", r.URL.Path)
		}
		fmt.Fprint(w, "ok")
	})
	defer backend.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	cfgPath := filepath.Join(t.TempDir(), "rhttp.toml")
	content := fmt.Sprintf(`
[[host]]
bind = "http://%s/github/"
target = "http://target.test/base/"
upstream = "%s"
timeout = 1000
`, addr, backend.Addr)
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{ConfigFile: cfgPath, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	resp, err := http.Get("http://" + addr + "/github/repo")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestRHTTPForbiddenPattern(t *testing.T) {
	backend := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	defer backend.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cfgPath := filepath.Join(t.TempDir(), "rhttp.toml")
	content := fmt.Sprintf(`
[[host]]
bind = "http://%s/"
target = "http://target.test/"
upstream = "%s"
403 = ["/private"]
`, addr, backend.Addr)
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{ConfigFile: cfgPath, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	resp, err := http.Get("http://" + addr + "/private")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusForbidden || string(body) != "<h1>Forbidden</h1>" || resp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("status %d, body %q, content type %q, error %v", resp.StatusCode, body, resp.Header.Get("Content-Type"), err)
	}
}

func TestRHTTPLoadCertificateFromBytesAndBase64(t *testing.T) {
	certPEM, keyPEM := testCertificatePEM(t)
	svc := &Service{cfg: Config{CertBytes: certPEM, KeyBytes: keyPEM}}
	cert, err := svc.loadCertificate("", "")
	if err != nil {
		t.Fatalf("loadCertificate bytes: %v", err)
	}
	if cert == nil || len(cert.Certificate) == 0 {
		t.Fatalf("empty certificate from bytes")
	}

	certArg := "base64://" + base64.StdEncoding.EncodeToString(certPEM)
	keyArg := "base64://" + base64.StdEncoding.EncodeToString(keyPEM)
	cert, err = (&Service{}).loadCertificate(certArg, keyArg)
	if err != nil {
		t.Fatalf("loadCertificate base64: %v", err)
	}
	if cert == nil || len(cert.Certificate) == 0 {
		t.Fatalf("empty certificate from base64")
	}
}

func TestRHTTPRoundRobinAndBindAliasHost(t *testing.T) {
	var firstCalls, secondCalls int32
	addr := freeRHTTPAddr(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	alias := net.JoinHostPort("alias.test", port)
	first := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&firstCalls, 1)
		if r.Host != "target.test" {
			t.Errorf("first Host = %q, want target.test", r.Host)
		}
		if got := r.Header.Get("X-Forwarded-Host"); got != alias {
			t.Errorf("X-Forwarded-Host = %q", got)
		}
		fmt.Fprint(w, "first")
	})
	defer first.Close()
	second := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&secondCalls, 1)
		if r.Host != "target.test" {
			t.Errorf("second Host = %q, want target.test", r.Host)
		}
		fmt.Fprint(w, "second")
	})
	defer second.Close()
	bind := "http://" + addr
	configPath := filepath.Join(t.TempDir(), "rhttp.toml")
	content := fmt.Sprintf(`
[[host]]
bind = %q
target = "http://target.test/"
upstream = %q
bind-alias = [%q]
`, bind+"/", first.Addr+" "+second.Addr, bind+" "+alias)
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{ConfigFile: configPath, Timeout: time.Second, LBMethod: "roundrobin", LBRetryTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	client := &http.Client{Timeout: 2 * time.Second}
	seen := map[string]bool{}
	for range 4 {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = alias
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body := make([]byte, 6)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		seen[string(body[:n])] = true
	}
	if !seen["first"] || !seen["second"] || firstCalls != 2 || secondCalls != 2 {
		t.Fatalf("seen=%v firstCalls=%d secondCalls=%d", seen, firstCalls, secondCalls)
	}
}

func TestRHTTPBatchSelectsHealthyBackend(t *testing.T) {
	dead := freeRHTTPAddr(t)
	healthy := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "healthy")
	})
	defer healthy.Close()

	addr := freeRHTTPAddr(t)
	configPath := filepath.Join(t.TempDir(), "rhttp.toml")
	content := fmt.Sprintf(`
[[host]]
bind = "http://%s/"
target = "http://target.test/"
upstream = "%s %s"
`, addr, dead, healthy.Addr)
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		ConfigFile:  configPath,
		Timeout:     2 * time.Second,
		LBMethod:    "batch",
		LBTimeout:   time.Second,
		LBRetryTime: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	client := &http.Client{Timeout: 3 * time.Second}
	for i := range 4 {
		resp, err := client.Get("http://" + addr + "/ping")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK || string(body) != "healthy" {
			t.Fatalf("request %d: status=%d body=%q err=%v", i, resp.StatusCode, body, readErr)
		}
	}
}

func TestRHTTPBindPathRequiresConfiguredPrefix(t *testing.T) {
	backend := httptestServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	defer backend.Close()
	addr := freeRHTTPAddr(t)
	configPath := filepath.Join(t.TempDir(), "rhttp.toml")
	content := fmt.Sprintf(`
[[host]]
bind = "http://%s/"
target = "http://target.test/"
upstream = %q
bind-path = ["/allowed", "/branch/"]
`, addr, backend.Addr)
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{ConfigFile: configPath, Timeout: time.Second, LBRetryTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	for path, want := range map[string]int{
		"/allowed/x": 200, "/allowedx": 200, "/branch/": 200, "/branch%2Fpage": 200,
		"/branch": 400, "/denied": 400,
	} {
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s status = %d, want %d", path, resp.StatusCode, want)
		}
	}
}

func TestRHTTPVirtualHostRoutesOnExplicitListener(t *testing.T) {
	backend := httptestServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s %s %s", r.Host, r.RequestURI, r.Header.Get("X-Forwarded-Proto"),
			r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-For"))
	})
	defer backend.Close()
	// Reserve the virtual host's port. An explicit listener must be able to
	// serve this Host header without opening another listening socket there.
	virtual, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer virtual.Close()
	host := virtual.Addr().String()
	file := filepath.Join(t.TempDir(), "routes.toml")
	toml := fmt.Sprintf(`
[[host]]
bind = "http://%s/"
target = "http://root.test/base/"
upstream = %q
bind-alias = ["http://%s alias.test:80"]
[[host]]
bind = "http://%s/api"
target = "http://api.test/v1/"
upstream = %q
403 = ["^/api/private"]
`, host, backend.Addr, host, host, backend.Addr)
	if err := os.WriteFile(file, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeRHTTPAddr(t)
	svc, err := New(Config{ConfigFile: file, LocalAddrs: []string{addr}, Timeout: 2 * time.Second,
		LBRetryTime: time.Hour, Rewrites: []string{"/old=/new"}})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		authority, path string
		status          int
		backendRequest  string
	}{
		{host, "/home", 200, "api.test /v1/home"},
		{host, "/apix", 200, "api.test /v1/apix"},
		{host, "/api/alpha%2Fbeta?q=x%2By", 200, "api.test /v1/api/alpha%2Fbeta?q=x%2By"},
		{host, "/a%70i%2Falpha%2fbeta", 200, "api.test /v1/a%70i%2Falpha%2fbeta"},
		{host, "/old/a%2Fb", 200, "api.test /v1/new/a%2Fb"},
		{host, "/api/private", 403, ""},
		{"alias.test:80", "/home", 200, "api.test /v1/home"},
		{"ALIAS.TEST:80", "/home", 400, ""},
		{"alias.test:80", "/api/private", 403, ""},
		{"alias.test", "/home", 400, ""},
	} {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.authority
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := tc.backendRequest + " http " + tc.authority + " 127.0.0.1"
		if err != nil || resp.StatusCode != tc.status || tc.status == 200 && string(body) != want {
			t.Fatalf("%s: status %d, response %q, error %v", tc.path, resp.StatusCode, body, err)
		}
	}
}

func TestRHTTPCLIBackendsKeepTheirOwnPathsAndHosts(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "%s %s", r.Host, r.RequestURI) }
	first, second := httptestServer(t, handler), httptestServer(t, handler)
	defer first.Close()
	defer second.Close()
	addr := freeRHTTPAddr(t)
	svc, err := New(Config{LocalAddrs: []string{addr}, LBRetryTime: time.Hour,
		Backends: []string{"http://" + first.Addr + "/one?region=a", "http://" + second.Addr + "/two?region=b"}})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	for _, want := range []string{first.Addr + " /one/item?region=a&q=42", second.Addr + " /two/item?region=b&q=42"} {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/item?q=42", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "public.test"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || string(body) != want {
			t.Fatalf("backend reply %q, status %d, error %v, want %q", body, resp.StatusCode, err, want)
		}
	}
}

func TestRHTTPDefaultCertificate(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "rhttp.toml")
	const config = `[[host]]
bind = "https://localhost:443/"
bind-alias = ["https://localhost:443/ alias.test:443"]
tlscert = "default"
target = "http://127.0.0.1/"
`
	if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{ConfigFile: cfg, LocalAddrs: []string{"127.0.0.1:0"}})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Trust only this service's newly generated certificate.
	cert := svc.routes[0].certificate
	if cert == nil || len(cert.Certificate) == 0 {
		t.Fatal("default certificate was not generated")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, name := range []string{"localhost", "alias.test"} {
		client, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", svc.listeners[0].Addr().String(),
			&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name})
		if err != nil {
			t.Fatalf("TLS handshake for %q: %v", name, err)
		}
		client.Close()
	}
}

func freeRHTTPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

type testBackend struct {
	Addr  string
	close func()
}

func (s testBackend) Close() { s.close() }

func httptestServer(t *testing.T, handler http.HandlerFunc) testBackend {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go srv.Serve(ln) //nolint:errcheck
	return testBackend{
		Addr: ln.Addr().String(),
		close: func() {
			_ = srv.Shutdown(context.Background())
		},
	}
}

func testCertificatePEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}
