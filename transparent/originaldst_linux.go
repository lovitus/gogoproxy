//go:build linux

package transparent

import (
	"fmt"
	"net"
	"unsafe"

	"github.com/sagernet/sing/common/control"
	"golang.org/x/sys/unix"
)

// Both Linux netfilter families expose the original destination through
// getsockopt. The IPv6 option is IP6T_SO_ORIGINAL_DST, which shares the value
// of SO_ORIGINAL_DST but uses the IPv6 protocol level.
const (
	soOriginalDst   = 80
	ip6tOriginalDst = 80
)

func getOriginalDstSockopt(fd int, level, option, size int) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("invalid original destination buffer size %d", size)
	}
	raw := make([]byte, size)
	length := uint32(len(raw))
	_, _, errno := unix.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd), uintptr(level), uintptr(option),
		uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&length)), 0,
	)
	if errno != 0 {
		return nil, errno
	}
	if length > uint32(len(raw)) {
		return nil, fmt.Errorf("original destination sockaddr length %d exceeds buffer %d", length, len(raw))
	}
	return raw[:length], nil
}

// OriginalDst returns the pre-NAT destination of a Linux TCP connection.
func OriginalDst(conn net.Conn) (string, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("transparent original destination requires *net.TCPConn, got %T", conn)
	}
	return control.Conn0(tcpConn, func(fd uintptr) (string, error) {
		if tcpConn.RemoteAddr().(*net.TCPAddr).IP.To4() != nil {
			raw, err := getOriginalDstSockopt(int(fd), unix.SOL_IP, soOriginalDst, unix.SizeofSockaddrInet4)
			if err != nil {
				return "", fmt.Errorf("IPv4 SO_ORIGINAL_DST: %w", err)
			}
			return parseIPv4OriginalDst(raw)
		}
		raw, err := getOriginalDstSockopt(int(fd), unix.IPPROTO_IPV6, ip6tOriginalDst, unix.SizeofSockaddrInet6)
		if err != nil {
			return "", fmt.Errorf("IPv6 IP6T_SO_ORIGINAL_DST: %w", err)
		}
		return parseIPv6OriginalDst(raw)
	})
}
