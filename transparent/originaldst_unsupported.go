//go:build !linux

package transparent

import "net"

func OriginalDst(net.Conn) (string, error) {
	return "", unsupportedOriginalDstError()
}
