package transparent

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"strconv"
)

func unsupportedOriginalDstError() error {
	return fmt.Errorf("transparent proxy original destination is only supported on linux, current platform is %s", runtime.GOOS)
}

func parseIPv4OriginalDst(raw []byte) (string, error) {
	if len(raw) < 8 {
		return "", fmt.Errorf("short ipv4 sockaddr: %d", len(raw))
	}
	if family := binary.NativeEndian.Uint16(raw[:2]); family != 2 {
		return "", fmt.Errorf("unexpected ipv4 sockaddr family %d", family)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	if port == 0 {
		return "", fmt.Errorf("invalid ipv4 destination port 0")
	}
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7])
	return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), nil
}

func parseIPv6OriginalDst(raw []byte) (string, error) {
	if len(raw) < 28 {
		return "", fmt.Errorf("short ipv6 sockaddr: %d", len(raw))
	}
	if family := binary.NativeEndian.Uint16(raw[:2]); family != 10 {
		return "", fmt.Errorf("unexpected ipv6 sockaddr family %d", family)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	if port == 0 {
		return "", fmt.Errorf("invalid ipv6 destination port 0")
	}
	ip := net.IP(append([]byte(nil), raw[8:24]...))
	host := ip.String()
	if scopeID := binary.NativeEndian.Uint32(raw[24:28]); scopeID != 0 {
		zone := strconv.FormatUint(uint64(scopeID), 10)
		if iface, err := net.InterfaceByIndex(int(scopeID)); err == nil {
			zone = iface.Name
		}
		host += "%" + zone
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port)), nil
}
