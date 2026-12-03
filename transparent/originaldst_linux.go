//go:build linux

package transparent

import (
	"fmt"
	"net"
	"unsafe"

	"github.com/sagernet/sing/common/control"
	"golang.org/x/sys/unix"
)

// OriginalDst returns the pre-NAT destination of a Linux TCP connection.
func OriginalDst(conn net.Conn) (string, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("transparent original destination requires *net.TCPConn, got %T", conn)
	}
	return control.Conn0(tcpConn, func(fd uintptr) (string, error) {
		// sing's redirect implementation uses these typed x/sys socket
		// options. Decode the IPv6 scope as well for link-local destinations.
		if tcpConn.RemoteAddr().(*net.TCPAddr).IP.To4() != nil {
			raw, err := unix.GetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IP, unix.SO_ORIGINAL_DST)
			if err != nil {
				return "", fmt.Errorf("IPv4 SO_ORIGINAL_DST: %w", err)
			}
			return parseIPv4OriginalDst(raw.Multiaddr[:])
		}
		raw, err := unix.GetsockoptIPv6MTUInfo(int(fd), unix.IPPROTO_IPV6, unix.SO_ORIGINAL_DST)
		if err != nil {
			return "", fmt.Errorf("IPv6 SO_ORIGINAL_DST: %w", err)
		}
		addr := (*[unix.SizeofSockaddrInet6]byte)(unsafe.Pointer(&raw.Addr))
		return parseIPv6OriginalDst(addr[:])
	})
}
