package utils

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func exchangeProxyDNS(ctx context.Context, query []byte, server string, timeout time.Duration, iface string) ([]byte, error) {
	var d net.Dialer
	if iface != "" {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				// The release still queries the configured DNS server on the
				// ordinary route when the kernel cannot bind this socket.
				if err := unix.BindToDevice(int(fd), iface); err != nil {
					Debug("DNS interface %q: %v", iface, err)
				}
			})
		}
	}
	return exchangeDirectDNS(ctx, query, server, timeout, d.DialContext)
}
