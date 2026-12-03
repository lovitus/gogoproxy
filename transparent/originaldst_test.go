package transparent

import "testing"

func TestParseIPv4OriginalDst(t *testing.T) {
	raw := []byte{0x02, 0x00, 0x01, 0xbb, 203, 0, 113, 7}
	got, err := parseIPv4OriginalDst(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got != "203.0.113.7:443" {
		t.Fatalf("got %q", got)
	}
}

func TestParseIPv6OriginalDst(t *testing.T) {
	raw := make([]byte, 28)
	raw[0] = 0x0a
	raw[2] = 0x1f
	raw[3] = 0x90
	copy(raw[8:24], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	got, err := parseIPv6OriginalDst(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got != "[2001:db8::1]:8080" {
		t.Fatalf("got %q", got)
	}
}
