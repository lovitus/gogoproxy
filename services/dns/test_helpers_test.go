package dns

import (
	"net"
	"testing"
)

// listenDNSUpstreamPair reserves one address for both DNS transports without
// allowing another parallel test to claim the other transport's port first.
func listenDNSUpstreamPair(t *testing.T) (*net.TCPListener, *net.UDPConn) {
	t.Helper()
	for attempt := 0; attempt < 32; attempt++ {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port := udp.LocalAddr().(*net.UDPAddr).Port
		tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			return tcp, udp
		}
		_ = udp.Close()
	}
	t.Fatal("unable to reserve a shared TCP and UDP DNS upstream address")
	return nil, nil
}
