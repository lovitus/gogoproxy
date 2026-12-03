package utils

import (
	"net"

	"github.com/sagernet/netlink"
)

func snapshotInterfaceAddresses() ([]bindAddress, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		names[iface.Index] = iface.Name
	}
	// IPv4 aliases share a link index. IFA_LABEL identifies the individual
	// configured address, whereas the interface name covers the whole link.
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	addresses := make([]bindAddress, 0, len(addrs))
	for _, addr := range addrs {
		if name := names[addr.LinkIndex]; name != "" && addr.IPNet != nil {
			addresses = append(addresses, bindAddress{interfaceName: name, label: addr.Label, ip: addr.IP})
		}
	}
	return addresses, nil
}
