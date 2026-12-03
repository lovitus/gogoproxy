package dns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

type systemResolvers struct{}

func (*systemResolvers) servers(context.Context, string) ([]netip.AddrPort, error) {
	size := uint32(15000) // GetAdaptersAddresses' recommended initial allocation.
	var storage []byte
	var first *windows.IpAdapterAddresses
	for {
		storage = make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&storage[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && size > uint32(len(storage)) {
			continue
		}
		if err != nil || size == 0 {
			return nil, err
		}
		break
	}
	var servers []netip.AddrPort
	for adapter := first; adapter != nil; adapter = adapter.Next {
		if adapter.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for entry := adapter.FirstDnsServerAddress; entry != nil; entry = entry.Next {
			if entry.Address.Sockaddr == nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(entry.Address.IP())
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				ip = ip.WithZone(strconv.FormatUint(uint64(adapter.Ipv6IfIndex), 10))
			}
			server := netip.AddrPortFrom(ip, 53)
			if !ip.IsUnspecified() && !slices.Contains(servers, server) {
				servers = append(servers, server)
			}
		}
	}
	return servers, nil
}
