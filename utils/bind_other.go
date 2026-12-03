//go:build !linux

package utils

import (
	"errors"
	"net"
)

func snapshotInterfaceAddresses() ([]bindAddress, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addresses []bindAddress
	var listErr error
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			listErr = errors.Join(listErr, err)
			continue
		}
		for _, addr := range addrs {
			if ip := ipFromAddr(addr); ip != nil {
				addresses = append(addresses, bindAddress{interfaceName: iface.Name, ip: ip})
			}
		}
	}
	return addresses, listErr
}
