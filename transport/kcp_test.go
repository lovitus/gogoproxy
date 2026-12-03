package transport

import (
	"math"
	"testing"
)

func TestKCPModeProfilesMatchDocs(t *testing.T) {
	cases := []struct {
		mode                      string
		nodelay, interval, resend int
		nc                        int
	}{
		{mode: "normal", nodelay: 0, interval: 40, resend: 2, nc: 1},
		{mode: "fast", nodelay: 0, interval: 30, resend: 2, nc: 1},
		{mode: "fast2", nodelay: 1, interval: 20, resend: 2, nc: 1},
		{mode: "fast3", nodelay: 1, interval: 10, resend: 2, nc: 1},
	}
	for _, tc := range cases {
		cfg := DefaultKCPConfig("secret")
		cfg.Mode = tc.mode
		applyKCPMode(&cfg)
		if cfg.NoDelay != tc.nodelay || cfg.Interval != tc.interval || cfg.Resend != tc.resend || cfg.NoCongestion != tc.nc {
			t.Fatalf("mode %s = nodelay:%d interval:%d resend:%d nc:%d", tc.mode, cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion)
		}
	}
}

func TestKCPBlockCryptMethods(t *testing.T) {
	for _, method := range []string{
		"aes", "aes-128", "aes-192", "salsa20", "blowfish", "twofish",
		"cast5", "3des", "tea", "xtea", "xor", "sm4", "none",
	} {
		cfg := DefaultKCPConfig("secret")
		cfg.Crypt = method
		if _, err := newKCPBlock(cfg); err != nil {
			t.Fatalf("method %s: %v", method, err)
		}
	}
	cfg := DefaultKCPConfig("secret")
	cfg.Crypt = "invalid"
	if _, err := newKCPBlock(cfg); err == nil {
		t.Fatal("expected unsupported crypt method error")
	}
}

func TestValidateKCPConfig(t *testing.T) {
	cfg := DefaultKCPConfig("secret")
	applyKCPMode(&cfg)
	if err := validateKCPConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.MTU = 0
	if err := validateKCPConfig(cfg); err == nil {
		t.Fatal("expected invalid MTU error")
	}
}

func TestKCPPacketAndShardBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name              string
		mtu, data, parity int
		valid             bool
	}{
		{"legacy-packet-ceiling", 1500, 10, 3, true},
		{"above-packet-ceiling", 1501, 10, 3, false},
		{"minimum-fec-payload", 53, 10, 3, true},
		{"no-room-for-fec-payload", 52, 10, 3, false},
		{"without-fec", 50, 0, 0, true},
		{"largest-shard-group", 1350, 240, 15, true},
		{"overflowing-shard-sum", 1350, math.MaxInt, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultKCPConfig("public-fixture")
			cfg.MTU, cfg.DataShard, cfg.ParityShard = tc.mtu, tc.data, tc.parity
			opts := Options{Type: "kcp", KCPConfig: &cfg}
			_, dialErr := NewDialer(opts)
			_, listenErr := NewListener(opts)
			if (dialErr == nil) != tc.valid || (listenErr == nil) != tc.valid {
				t.Fatalf("dialer error %v, listener error %v, valid %t", dialErr, listenErr, tc.valid)
			}
		})
	}
}
