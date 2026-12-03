//go:build !darwin

package dns

import (
	"errors"
	"fmt"
	"net"
	"runtime"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type dnsPacketConn struct{ *net.UDPConn }

func newDNSPacketConn(conn *net.UDPConn) (*dnsPacketConn, error) {
	// miekg/dns uses packet information to reply from the queried address.
	if conn.LocalAddr().(*net.UDPAddr).IP.IsUnspecified() && runtime.GOOS != "windows" {
		v4err := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
		v6err := ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
		if v4err != nil && v6err != nil {
			return nil, fmt.Errorf("enable DNS destination addresses: %w", errors.Join(v4err, v6err))
		}
	}
	return &dnsPacketConn{conn}, nil
}

func (c *dnsPacketConn) readQuery(buf []byte) (int, *mdns.SessionUDP, error) {
	return mdns.ReadFromSessionUDP(c.UDPConn, buf)
}

func (c *dnsPacketConn) writeReply(reply []byte, session *mdns.SessionUDP) (int, error) {
	return mdns.WriteToSessionUDP(c.UDPConn, reply, session)
}
