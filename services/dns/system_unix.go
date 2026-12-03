//go:build !windows && !darwin

package dns

import (
	"context"
	"net/netip"
	"slices"

	mdns "github.com/miekg/dns"
)

type systemResolvers struct{}

func (*systemResolvers) servers(context.Context, string) ([]netip.AddrPort, error) {
	cfg, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	var servers []netip.AddrPort
	for _, host := range cfg.Servers {
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.IsUnspecified() {
			continue
		}
		server := netip.AddrPortFrom(ip.Unmap(), 53)
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	return servers, nil
}
