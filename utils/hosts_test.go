package utils

import (
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestParseHostsAndLookup(t *testing.T) {
	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts")
	fileContent := "# comment line\n127.0.0.1 a.test b.test # inline comment\n2001:db8::1 ipv6.test\n192.0.2.5@inline-in-file.test\n"
	if err := os.WriteFile(hostsFile, []byte(fileContent), 0o600); err != nil {
		t.Fatal(err)
	}
	b64Spec := "base64://" + base64.StdEncoding.EncodeToString([]byte("198.51.100.2 b64.test\n"))

	tests := []struct {
		name    string
		spec    string
		host    string
		wantIP  string
		wantOK  bool
		wantErr bool
	}{
		{name: "empty", spec: "", host: "a.test", wantOK: false},
		{name: "inline single", spec: "1.1.1.1@a.com", host: "a.com", wantIP: "1.1.1.1", wantOK: true},
		{name: "inline multiple", spec: "1.1.1.1@a.com,2.2.2.2@b.com", host: "B.COM.:443", wantIP: "2.2.2.2", wantOK: true},
		{name: "inline ipv6", spec: "[2001:db8::9]@v6.test,1.1.1.1@v4.test", host: "v6.test", wantIP: "2001:db8::9", wantOK: true},
		{name: "str protocol hosts", spec: "str://192.0.2.10 alpha.test beta.test,192.0.2.11 gamma.test", host: "beta.test", wantIP: "192.0.2.10", wantOK: true},
		{name: "str protocol at-format", spec: "str://192.0.2.12@delta.test", host: "delta.test", wantIP: "192.0.2.12", wantOK: true},
		{name: "base64 protocol", spec: b64Spec, host: "b64.test", wantIP: "198.51.100.2", wantOK: true},
		{name: "file protocol", spec: "file://" + hostsFile, host: "b.test", wantIP: "127.0.0.1", wantOK: true},
		{name: "plain file path ipv6", spec: hostsFile, host: "ipv6.test", wantIP: "2001:db8::1", wantOK: true},
		{name: "plain file path at-entry", spec: hostsFile, host: "inline-in-file.test", wantIP: "192.0.2.5", wantOK: true},
		{name: "miss", spec: "1.1.1.1@a.com", host: "other.com", wantOK: false},
		{name: "invalid inline ip", spec: "999.999.999.999@a.com", wantErr: true},
		{name: "invalid str line", spec: "str://not-an-ip host.test", wantErr: true},
		{name: "missing file", spec: filepath.Join(dir, "missing.hosts"), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := ParseHosts(tc.spec)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseHosts(%q) succeeded unexpectedly", tc.spec)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseHosts(%q): %v", tc.spec, err)
			}
			ips, ok := h.Lookup(tc.host)
			if ok != tc.wantOK {
				t.Fatalf("Lookup(%q) ok=%v, want %v (ips=%v)", tc.host, ok, tc.wantOK, ips)
			}
			if tc.wantOK {
				want := net.ParseIP(tc.wantIP)
				if len(ips) == 0 || !ips[0].Equal(want) {
					t.Fatalf("Lookup(%q) = %v, want %s", tc.host, ips, tc.wantIP)
				}
			}
		})
	}
}

func TestProxyDNSResolverAppliesHostsBeforeDNS(t *testing.T) {
	// Point DNS at an unreachable port so any DNS query would fail.
	r, err := NewProxyDNSResolverWithHosts([]string{"127.0.0.1:1"}, 0, "", "127.0.0.1@override.invalid")
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.ResolveAddr(t.Context(), "override.invalid:8443")
	if err != nil {
		t.Fatalf("ResolveAddr with hosts override failed: %v", err)
	}
	if got != "127.0.0.1:8443" {
		t.Fatalf("ResolveAddr = %q, want 127.0.0.1:8443", got)
	}

	// Hosts-only resolver (no --dns-address) also resolves overrides directly.
	hostsOnly, err := NewProxyDNSResolverWithHosts(nil, 0, "", "192.0.2.55@only.invalid")
	if err != nil {
		t.Fatal(err)
	}
	got, err = hostsOnly.ResolveAddr(t.Context(), "only.invalid:80")
	if err != nil || got != "192.0.2.55:80" {
		t.Fatalf("hosts-only ResolveAddr = %q, err=%v", got, err)
	}
	// Non-matching host passes through untouched when no custom DNS servers are configured.
	got, err = hostsOnly.ResolveAddr(t.Context(), "unmatched.example:80")
	if err != nil || got != "unmatched.example:80" {
		t.Fatalf("hosts-only unmatched ResolveAddr = %q, err=%v", got, err)
	}
}
