package utils

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestSelectBindIP(t *testing.T) {
	tests := []struct {
		name       string
		bindListen bool
		rules      []string
		listener   string
		want       string
	}{
		{
			name:     "port rule wins",
			rules:    []string{"127.0.0.2:8080", "127.0.0.3:*"},
			listener: "0.0.0.0:8080",
			want:     "127.0.0.2",
		},
		{
			name:     "wildcard rule",
			rules:    []string{"127.0.0.3:*"},
			listener: "0.0.0.0:9090",
			want:     "127.0.0.3",
		},
		{
			name:       "bind listen concrete ip",
			bindListen: true,
			listener:   "127.0.0.1:9090",
			want:       "127.0.0.1",
		},
		{
			name:       "bind listen unspecified ignored",
			bindListen: true,
			listener:   "0.0.0.0:9090",
			want:       "",
		},
		{
			name:       "scoped IPv6 listener",
			bindListen: true,
			listener:   "[fe80::1%lan0]:9090",
			want:       "fe80::1%lan0",
		},
		{
			name:       "explicit IPv6 source on an IPv4 listener",
			rules:      []string{"[2001:db8::1]:8080"},
			bindListen: true,
			listener:   "127.0.0.1:8080",
			want:       "2001:db8::1",
		},
		{
			name:       "explicit IPv4 source on an IPv6 listener",
			rules:      []string{"127.0.0.2:8080"},
			bindListen: true,
			listener:   "[::1]:8080",
			want:       "127.0.0.2",
		},
		{
			name:     "ip wildcard selector",
			rules:    []string{"127.*:*"},
			listener: "0.0.0.0:9090",
			want:     "127.0.0.1",
		},
		{
			name:     "comma selector fallback",
			rules:    []string{"missing_interface,127.*:*"},
			listener: "0.0.0.0:9090",
			want:     "127.0.0.1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SelectBindIP(tt.bindListen, tt.rules, tt.listener)
			if got != tt.want {
				t.Fatalf("SelectBindIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBindSelectorHonorsRefreshInterval(t *testing.T) {
	selector := NewBindSelector(false, []string{"ppp*:*"}, time.Hour)
	calls := 0
	selector.listAddresses = func() ([]bindAddress, error) {
		calls++
		return []bindAddress{{interfaceName: "ppp0", ip: net.ParseIP("192.0.2.10")}}, nil
	}
	for range 3 {
		if got := selector.Select("0.0.0.0:8080"); got != "192.0.2.10" {
			t.Fatalf("Select = %q", got)
		}
	}
	if calls != 1 {
		t.Fatalf("interface snapshots = %d, want 1", calls)
	}
	selector.addressesUntil = time.Time{}
	_ = selector.Select("0.0.0.0:8080")
	if calls != 2 {
		t.Fatalf("interface snapshots after expiry = %d, want 2", calls)
	}
}

func TestBindSelectorDoesNotDialUnboundForInvalidPort(t *testing.T) {
	for _, port := range []string{"", "-1", "https", "65536"} {
		selector := NewBindSelector(false, []string{"127.0.0.2:" + port}, 0)
		if source, err := selector.SelectForDial("127.0.0.1:8080"); err == nil {
			t.Errorf("port %q returned source %q without an error", port, source)
		}
	}
	selector := NewBindSelector(false, []string{"127.0.0.2:08080"}, 0)
	if source, err := selector.SelectForDial("127.0.0.1:8080"); err != nil || source != "127.0.0.2" {
		t.Fatalf("decimal port with leading zero: source %q, err %v", source, err)
	}
}

func TestWildcardMatch(t *testing.T) {
	tests := map[string]bool{
		"eth0.*|eth0.1":            true,
		"192.168.?.*|192.168.1.20": true,
		"pppoe??|pppoe01":          true,
		"pppoe??|pppoe001":         false,
	}
	for key, want := range tests {
		parts := strings.Split(key, "|")
		got := wildcardMatch(parts[0], parts[1])
		if got != want {
			t.Fatalf("wildcardMatch(%q, %q) = %v, want %v", parts[0], parts[1], got, want)
		}
	}
}

func TestResolveBindSelectorChoosesFromCombinedLiteralPool(t *testing.T) {
	allowed := map[string]bool{"127.0.0.2": true, "127.0.0.3": true}
	selector := NewBindSelector(false, []string{"127.0.0.2,127.0.0.3:*"}, time.Hour)
	for range 20 {
		if got := selector.Select("0.0.0.0:8080"); !allowed[got] {
			t.Fatalf("unexpected selected IP %q", got)
		}
	}
}
