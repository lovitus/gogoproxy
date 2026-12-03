package dns

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type dnsPacketConn struct {
	*net.UDPConn
	oob []byte // reused by the single listener reader
}

func newDNSPacketConn(conn *net.UDPConn) (*dnsPacketConn, error) {
	// A dual-stack socket can deliver control messages from either family.
	// If neither option is available, ordinary UDP replies still work.
	_ = ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst, true)
	_ = ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst, true)
	oob := append(ipv4.NewControlMessage(ipv4.FlagDst), ipv6.NewControlMessage(ipv6.FlagDst)...)
	return &dnsPacketConn{conn, oob}, nil
}

type dnsUDPSession struct {
	peer   *net.UDPAddr
	hasDst bool
}

func (s dnsUDPSession) RemoteAddr() net.Addr { return s.peer }

func (c *dnsPacketConn) readQuery(buf []byte) (int, dnsUDPSession, error) {
	n, size, flags, peer, err := c.ReadMsgUDP(buf, c.oob)
	session := dnsUDPSession{peer: peer}
	if err == nil && size > 0 && flags&unix.MSG_CTRUNC == 0 {
		oob := c.oob[:size]
		var v4 ipv4.ControlMessage
		var v6 ipv6.ControlMessage
		session.hasDst = (v4.Parse(oob) == nil && v4.Dst != nil && !v4.Dst.IsUnspecified()) ||
			(v6.Parse(oob) == nil && v6.Dst != nil && !v6.Dst.IsUnspecified())
	}
	return n, session, err
}

func (c *dnsPacketConn) writeReply(reply []byte, s dnsUDPSession) (int, error) {
	// v15.2's sendmsg with destination information put a NUL on the wire for
	// an empty reply. Sending PKTINFO can unbind a Darwin socket (miekg/dns#724).
	if len(reply) == 0 && s.hasDst {
		reply = []byte{0}
	}
	return c.WriteToUDP(reply, s.peer)
}
