package utils

import "testing"

func TestParseByteRate(t *testing.T) {
	tests := map[string]int64{
		"":     0,
		"0":    0,
		"512":  512,
		"1K":   1024,
		"2KB":  2048,
		"1.5M": 1572864,
		"2MiB": 2 * 1024 * 1024,
		"1G":   1024 * 1024 * 1024,
		" 3m ": 3 * 1024 * 1024,
	}
	for input, want := range tests {
		got, err := ParseByteRate(input)
		if err != nil {
			t.Fatalf("ParseByteRate(%q) returned error: %v", input, err)
		}
		if got != want {
			t.Fatalf("ParseByteRate(%q) = %d, want %d", input, got, want)
		}
	}
}

func TestParseByteRateRejectsInvalidValues(t *testing.T) {
	for _, input := range []string{"K", "-1", "abc"} {
		if _, err := ParseByteRate(input); err == nil {
			t.Fatalf("ParseByteRate(%q) should fail", input)
		}
	}
}
