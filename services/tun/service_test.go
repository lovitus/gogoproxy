package tun

import "testing"

func TestParseAddresses(t *testing.T) {
	v4, v6, err := parseAddresses("198.18.0.1/30", "fdfe:dcba:9876::1/126")
	if err != nil {
		t.Fatal(err)
	}
	if len(v4) != 1 || v4[0].String() != "198.18.0.1/30" {
		t.Fatalf("IPv4 prefixes = %v", v4)
	}
	if len(v6) != 1 || v6[0].String() != "fdfe:dcba:9876::1/126" {
		t.Fatalf("IPv6 prefixes = %v", v6)
	}
}

func TestOptionsForConfigPreservesDeviceSettings(t *testing.T) {
	cfg := Config{
		Name: "tun-test", Inet4Address: "198.18.0.1/30",
		Inet6Address: "fdfe:dcba:9876::1/126", MTU: 1400, AutoRoute: true,
	}
	opts, err := optionsForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Name != cfg.Name || opts.MTU != cfg.MTU || !opts.AutoRoute || !opts.StrictRoute {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if len(opts.Inet4Address) != 1 || len(opts.Inet6Address) != 1 {
		t.Fatalf("addresses missing from options: %+v", opts)
	}
}

func TestParseAddressesRejectsInvalidPrefix(t *testing.T) {
	if _, _, err := parseAddresses("not-a-prefix", ""); err == nil {
		t.Fatal("expected invalid IPv4 prefix error")
	}
	if _, _, err := parseAddresses("", "not-a-prefix"); err == nil {
		t.Fatal("expected invalid IPv6 prefix error")
	}
}
