//go:build !linux

package utils

import (
	"context"
	"runtime"
	"time"
)

func exchangeProxyDNS(ctx context.Context, query []byte, server string, timeout time.Duration, iface string) ([]byte, error) {
	// The Darwin v15.2 outbound resolver lets the OS route its sockets.
	if runtime.GOOS == "darwin" {
		iface = ""
	}
	return ExchangeDirectDNS(ctx, query, server, timeout, iface)
}
