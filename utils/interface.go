package utils

import (
	"fmt"
	"net"
	"net/netip"
)

func InterfaceLocalIP(name, remoteAddr string) (net.IP, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("dns interface %q: %w", name, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("dns interface %q addresses: %w", name, err)
	}
	host, _, _ := net.SplitHostPort(remoteAddr)
	remote, _ := netip.ParseAddr(host)
	wantIPv4 := !remote.IsValid() || remote.Unmap().Is4()
	var fallback net.IP
	for _, addr := range addrs {
		ip := ipFromAddr(addr)
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		if fallback == nil {
			fallback = ip
		}
		if wantIPv4 && ip.To4() != nil {
			return ip, nil
		}
		if !wantIPv4 && ip.To4() == nil {
			return ip, nil
		}
	}
	if !remote.IsValid() && fallback != nil {
		return fallback, nil
	}
	return nil, fmt.Errorf("dns interface %q has no usable address", name)
}
