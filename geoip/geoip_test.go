package geoip

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"goproxy/utils"
)

func TestNewRejectsMissingAndInvalidDatabase(t *testing.T) {
	if _, err := New(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Fatal("expected missing database error")
	}
	path := filepath.Join(t.TempDir(), "invalid.mmdb")
	if err := os.WriteFile(path, []byte("not an mmdb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(path); err == nil {
		t.Fatal("expected invalid database error")
	}
}

type stubIPResolver struct {
	fn func(ctx context.Context, host string) ([]net.IP, error)
}

func (s stubIPResolver) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	return s.fn(ctx, host)
}

// buildMinimalCountryMMDB builds a valid 1-node IPv4 MMDB where bit 0 == 0
// (0.0.0.0/1, e.g. 127.0.0.1) maps to leftCC and bit 0 == 1 (128.0.0.0/1,
// e.g. 198.51.100.1) maps to rightCC.
func buildMinimalCountryMMDB(leftCC, rightCC string) []byte {
	encodeString := func(s string) []byte {
		b := make([]byte, 0, 1+len(s))
		b = append(b, byte((2<<5)|len(s)))
		return append(b, s...)
	}
	encodeUint16 := func(v byte) []byte {
		return []byte{byte((5 << 5) | 1), v}
	}
	encodeUint32 := func(v byte) []byte {
		return []byte{byte((6 << 5) | 1), v}
	}
	encodeCountry := func(cc string) []byte {
		var out bytes.Buffer
		out.WriteByte(byte((7 << 5) | 1)) // map(1)
		out.Write(encodeString("country"))
		out.WriteByte(byte((7 << 5) | 1)) // map(1)
		out.Write(encodeString("iso_code"))
		out.Write(encodeString(cc))
		return out.Bytes()
	}

	leftData := encodeCountry(leftCC)
	rightData := encodeCountry(rightCC)
	const nodeCount = 1
	const separatorSize = 16
	leftRecord := nodeCount + separatorSize
	rightRecord := nodeCount + separatorSize + len(leftData)

	var buf bytes.Buffer
	// 1 node, 24-bit left record + 24-bit right record.
	buf.Write([]byte{byte(leftRecord >> 16), byte(leftRecord >> 8), byte(leftRecord)})
	buf.Write([]byte{byte(rightRecord >> 16), byte(rightRecord >> 8), byte(rightRecord)})
	// 16-byte data section separator.
	buf.Write(make([]byte, separatorSize))
	// Data section.
	buf.Write(leftData)
	buf.Write(rightData)
	// Metadata marker + metadata map.
	buf.WriteString("\xAB\xCD\xEFMaxMind.com")
	buf.WriteByte(byte((7 << 5) | 4)) // map(4)
	buf.Write(encodeString("ip_version"))
	buf.Write(encodeUint16(4))
	buf.Write(encodeString("node_count"))
	buf.Write(encodeUint32(nodeCount))
	buf.Write(encodeString("record_size"))
	buf.Write(encodeUint16(24))
	buf.Write(encodeString("binary_format_major_version"))
	buf.Write(encodeUint16(2))
	return buf.Bytes()
}

func TestLookupCountryWithCustomResolver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test-country.mmdb")
	if err := os.WriteFile(path, buildMinimalCountryMMDB("CN", "US"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	var seenHost string
	var seenCtxCanceled bool
	resolver := stubIPResolver{fn: func(ctx context.Context, host string) ([]net.IP, error) {
		seenHost = host
		seenCtxCanceled = ctx.Err() != nil
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch host {
		case "cn.invalid":
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		case "us.invalid":
			return []net.IP{net.IPv4(198, 51, 100, 1)}, nil
		default:
			return nil, nil
		}
	}}

	cc, err := reader.LookupCountryWithResolver(t.Context(), resolver, "cn.invalid.:443")
	if err != nil || cc != "CN" || seenHost != "cn.invalid" {
		t.Fatalf("cn.invalid lookup = %q (host=%q), err=%v", cc, seenHost, err)
	}
	cc, err = reader.LookupCountryWithResolver(t.Context(), resolver, "us.invalid:80")
	if err != nil || cc != "US" || seenHost != "us.invalid" {
		t.Fatalf("us.invalid lookup = %q (host=%q), err=%v", cc, seenHost, err)
	}

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	cc, err = reader.LookupCountryWithResolver(canceledCtx, resolver, "cn.invalid:443")
	if err != nil || cc != "" || !seenCtxCanceled {
		t.Fatalf("canceled lookup = %q, seenCtxCanceled=%v, err=%v", cc, seenCtxCanceled, err)
	}

	// Typed-nil *utils.DNSResolver must not trigger a nil-pointer failure.
	var nilResolver *utils.DNSResolver
	cc, err = reader.LookupCountryWithResolver(t.Context(), nilResolver, "198.51.100.1:443")
	if err != nil || cc != "US" {
		t.Fatalf("typed-nil resolver IP literal lookup = %q, err=%v", cc, err)
	}
}
