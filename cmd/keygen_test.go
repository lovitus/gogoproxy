package cmd

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestKeygenPreservesExistingFilesAndConcurrentPairs(t *testing.T) {
	for _, existing := range []string{".crt", ".key"} {
		t.Run(existing, func(t *testing.T) {
			dir := t.TempDir()
			prefix := filepath.Join(dir, "identity")
			previous := []byte("existing file to preserve")
			if err := os.WriteFile(prefix+existing, previous, 0600); err != nil {
				t.Fatal(err)
			}
			if err := generateSelfSignedCertificate(prefix, "identity.test"); !errors.Is(err, os.ErrExist) {
				t.Fatalf("expected an existing-file error, got %v", err)
			}
			data, err := os.ReadFile(prefix + existing)
			if err != nil || !bytes.Equal(data, previous) {
				t.Fatalf("existing %s changed: %v", existing, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("incomplete pair or staging files left: %v, %v", entries, err)
			}
		})
	}
	dir := t.TempDir()
	prefix := filepath.Join(dir, "identity")
	start := make(chan struct{})
	const attempts = 8
	results := make(chan error, attempts)
	for range attempts {
		go func() {
			<-start
			results <- generateSelfSignedCertificate(prefix, "identity.test")
		}()
	}
	close(start)
	winners := 0
	for range attempts {
		err := <-results
		if err == nil {
			winners++
		} else if !errors.Is(err, os.ErrExist) {
			t.Fatalf("competing generation: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("%d generators reported installing the pair", winners)
	}
	if _, err := tls.LoadX509KeyPair(prefix+".crt", prefix+".key"); err != nil {
		t.Fatalf("installed certificate and key do not match: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Fatalf("unexpected files after generation: %v, %v", entries, err)
	}
}

func TestResolveKeygenOptionsCompatChildFlag(t *testing.T) {
	fs := newTestKeygenFlagSet(t, "-s", "-C", "proxy", "-c", "goproxy")
	opts, err := resolveKeygenOptions(fs)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.sign || opts.ca != "proxy" || opts.certName != "goproxy" {
		t.Fatalf("opts = %#v, want sign ca=proxy certName=goproxy", opts)
	}
}

func TestResolveKeygenOptionsExplicitCAStillWorks(t *testing.T) {
	fs := newTestKeygenFlagSet(t, "-s", "--ca", "root", "-C", "leaf")
	opts, err := resolveKeygenOptions(fs)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.sign || opts.ca != "root" || opts.certName != "leaf" {
		t.Fatalf("opts = %#v, want sign ca=root certName=leaf", opts)
	}
}

func TestResolveKeygenOptionsRejectsDestructiveSignDefaults(t *testing.T) {
	fs := newTestKeygenFlagSet(t, "-s")
	if _, err := resolveKeygenOptions(fs); err == nil {
		t.Fatal("expected sign mode without child or explicit CA to fail")
	}

	fs = newTestKeygenFlagSet(t, "-s", "--ca", "same", "-C", "same")
	if _, err := resolveKeygenOptions(fs); err == nil {
		t.Fatal("expected identical CA and child prefixes to fail")
	}
}

func TestGenerateAndSignCertificatesUseRequestedCommonName(t *testing.T) {
	dir := t.TempDir()
	caPrefix := filepath.Join(dir, "proxy")
	if err := generateSelfSignedCertificate(caPrefix, "ca.example"); err != nil {
		t.Fatal(err)
	}
	ca := readTestCertificate(t, caPrefix+".crt")
	if ca.Subject.CommonName != "ca.example" || len(ca.DNSNames) != 1 || ca.DNSNames[0] != "ca.example" {
		t.Fatalf("unexpected CA identity: CN=%q DNS=%v", ca.Subject.CommonName, ca.DNSNames)
	}
	info, err := os.Stat(caPrefix + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("private key mode = %o, want no group/other permissions", info.Mode().Perm())
	}

	childPrefix := filepath.Join(dir, "child")
	if err := signCertificate(caPrefix, childPrefix, "child.example"); err != nil {
		t.Fatal(err)
	}
	child := readTestCertificate(t, childPrefix+".crt")
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := child.Verify(x509.VerifyOptions{Roots: roots, DNSName: "child.example"}); err != nil {
		t.Fatalf("verify signed child: %v", err)
	}
}

func TestResolveCertificateCommonNameIsRandomByDefault(t *testing.T) {
	a, err := resolveCertificateCommonName("")
	if err != nil {
		t.Fatal(err)
	}
	b, err := resolveCertificateCommonName("")
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !strings.HasSuffix(a, ".invalid") || !strings.HasSuffix(b, ".invalid") {
		t.Fatalf("default names are not distinct random domains: %q %q", a, b)
	}
}

func readTestCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("no PEM block in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newTestKeygenFlagSet(t *testing.T, args ...string) *pflag.FlagSet {
	t.Helper()
	fs := pflag.NewFlagSet("keygen", pflag.ContinueOnError)
	fs.StringP("cert", "C", "proxy", "")
	fs.BoolP("sign", "s", false, "")
	fs.StringP("ca", "", "proxy", "")
	fs.StringP("child", "c", "", "")
	fs.StringP("common-name", "n", "", "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestKeygenCNAliasAndDaysValidity(t *testing.T) {
	fs := pflag.NewFlagSet("keygen-full", pflag.ContinueOnError)
	fs.StringP("cert", "C", "proxy", "")
	fs.BoolP("sign", "s", false, "")
	fs.StringP("ca", "", "proxy", "")
	fs.StringP("child", "c", "", "")
	cn := fs.StringP("common-name", "n", "", "")
	fs.StringVar(cn, "cn", "", "")
	fs.IntP("days", "d", defaultKeygenDays, "")
	if err := fs.Parse([]string{"--cn", "alias.example", "-d", "45"}); err != nil {
		t.Fatal(err)
	}
	opts, err := resolveKeygenOptions(fs)
	if err != nil {
		t.Fatal(err)
	}
	if opts.commonName != "alias.example" || opts.days != 45 {
		t.Fatalf("opts = %+v, want cn=alias.example days=45", opts)
	}

	prefix := filepath.Join(t.TempDir(), "custom-days")
	if err := generateSelfSignedCertificateWithDays(prefix, opts.commonName, opts.days); err != nil {
		t.Fatal(err)
	}
	cert := readTestCertificate(t, prefix+".crt")
	if want := cert.NotBefore.AddDate(0, 0, 45); !cert.NotAfter.Equal(want) {
		t.Fatalf("NotAfter = %v, want %v", cert.NotAfter, want)
	}

	// Non-positive --days must be rejected.
	for _, bad := range []string{"0", "-5"} {
		badFS := pflag.NewFlagSet("keygen-bad-days", pflag.ContinueOnError)
		badFS.StringP("cert", "C", "proxy", "")
		badFS.BoolP("sign", "s", false, "")
		badFS.StringP("ca", "", "proxy", "")
		badFS.StringP("child", "c", "", "")
		badCN := badFS.StringP("common-name", "n", "", "")
		badFS.StringVar(badCN, "cn", "", "")
		badFS.IntP("days", "d", defaultKeygenDays, "")
		if err := badFS.Parse([]string{"--days", bad}); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveKeygenOptions(badFS); err == nil {
			t.Fatalf("expected --days=%s to be rejected", bad)
		}
	}
}
