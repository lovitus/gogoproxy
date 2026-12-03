package utils

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

func ParseByteRate(value string) (int64, error) {
	s := strings.TrimSpace(value)
	if s == "" {
		return 0, nil
	}
	upper := strings.ToUpper(s)
	multiplier := float64(1)
	for _, suffix := range []struct {
		text string
		mult float64
	}{
		{"KIB", 1024},
		{"KB", 1024},
		{"K", 1024},
		{"MIB", 1024 * 1024},
		{"MB", 1024 * 1024},
		{"M", 1024 * 1024},
		{"GIB", 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"G", 1024 * 1024 * 1024},
	} {
		if strings.HasSuffix(upper, suffix.text) {
			s = strings.TrimSpace(s[:len(s)-len(suffix.text)])
			multiplier = suffix.mult
			break
		}
	}
	if s == "" {
		return 0, fmt.Errorf("missing number")
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, fmt.Errorf("rate must be finite")
	}
	if n < 0 {
		return 0, fmt.Errorf("rate must be non-negative")
	}
	rate := n * multiplier
	if math.IsNaN(rate) || math.IsInf(rate, 0) {
		return 0, fmt.Errorf("rate must be finite")
	}
	if rate > math.MaxInt64 {
		return 0, fmt.Errorf("rate overflows int64")
	}
	if rate > 0 && rate < 1 {
		return 0, fmt.Errorf("rate must be at least 1 byte per second")
	}
	return int64(rate), nil
}
