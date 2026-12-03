package utils

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// UDPPacketAddr retains the destination and interface of one received datagram.
// Its net.Addr methods identify the client, including through cipher wrappers.
type UDPPacketAddr struct {
	Client, Local netip.AddrPort
	ifIndex       int
}

func (p UDPPacketAddr) Network() string     { return "udp" }
func (p UDPPacketAddr) String() string      { return p.Client.String() }
func (p UDPPacketAddr) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(p.Local) }

// UDPListener replies from the address to which each datagram was sent.
type UDPListener struct {
	*net.UDPConn
	readMu           sync.Mutex
	addr             netip.AddrPort
	oob              []byte
	requireDst       bool
	warnedMissingDst bool
}

func ListenUDPPackets(ctx context.Context, address string, requireDst bool) (*UDPListener, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	c := pc.(*net.UDPConn)
	l := &UDPListener{UDPConn: c, addr: c.LocalAddr().(*net.UDPAddr).AddrPort(), requireDst: requireDst}
	if !l.addr.Addr().IsUnspecified() {
		return l, nil
	}
	opt4 := ipv4.FlagDst | ipv4.FlagInterface
	opt6 := ipv6.FlagDst | ipv6.FlagInterface
	err4 := ipv4.NewPacketConn(c).SetControlMessage(opt4, true)
	err6 := ipv6.NewPacketConn(c).SetControlMessage(opt6, true)
	size := len(ipv4.NewControlMessage(opt4)) + len(ipv6.NewControlMessage(opt6))
	if err4 != nil && err6 != nil || size == 0 {
		if requireDst {
			_ = c.Close()
			return nil, fmt.Errorf("destination address unavailable on wildcard UDP listener %s, bind a specific IP: %w", address, errors.Join(errors.ErrUnsupported, err4, err6))
		}
		return l, nil
	}
	l.oob = make([]byte, size)
	return l, nil
}

func (l *UDPListener) ReadFrom(b []byte) (int, net.Addr, error) {
	n, path, err := l.ReadPacket(b)
	if err != nil {
		return n, nil, err
	}
	return n, path, nil
}

func (l *UDPListener) WriteTo(b []byte, addr net.Addr) (int, error) {
	if path, ok := addr.(UDPPacketAddr); ok {
		if err := l.ReplyTo(path)(b); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return l.UDPConn.WriteTo(b, addr)
}

func (l *UDPListener) ReadPacket(b []byte) (int, UDPPacketAddr, error) {
	if l.oob == nil {
		n, client, err := l.ReadFromUDPAddrPort(b)
		return n, UDPPacketAddr{Client: netip.AddrPortFrom(client.Addr().Unmap(), client.Port()), Local: l.addr}, err
	}
	l.readMu.Lock()
	defer l.readMu.Unlock()
	for {
		n, size, _, client, err := l.ReadMsgUDPAddrPort(b, l.oob)
		if err != nil {
			return 0, UDPPacketAddr{}, err
		}
		var cm4 ipv4.ControlMessage
		var cm6 ipv6.ControlMessage
		var dst net.IP
		var ifIndex int
		if cm4.Parse(l.oob[:size]) == nil && cm4.Dst != nil {
			dst, ifIndex = cm4.Dst, cm4.IfIndex
		} else if cm6.Parse(l.oob[:size]) == nil {
			dst, ifIndex = cm6.Dst, cm6.IfIndex
		}
		ip, ok := netip.AddrFromSlice(dst)
		if !ok || ip.IsUnspecified() {
			if !l.requireDst {
				return n, UDPPacketAddr{Client: netip.AddrPortFrom(client.Addr().Unmap(), client.Port()), Local: l.addr}, nil
			}
			if !l.warnedMissingDst {
				Warn("udp %s: dropping datagram without the required destination address", l.addr)
				l.warnedMissingDst = true
			}
			continue
		}
		ip = ip.Unmap()
		if ip.Is6() && ip.IsLinkLocalUnicast() && ifIndex > 0 {
			ip = ip.WithZone(strconv.Itoa(ifIndex))
		}
		return n, UDPPacketAddr{
			Client: netip.AddrPortFrom(client.Addr().Unmap(), client.Port()),
			Local:  netip.AddrPortFrom(ip, l.addr.Port()), ifIndex: ifIndex,
		}, nil
	}
}

func (l *UDPListener) ReplyTo(path UDPPacketAddr) func([]byte) error {
	var control []byte
	if l.oob != nil && !path.Local.Addr().IsUnspecified() {
		ip := path.Local.Addr()
		if ip.Is4() {
			control = (&ipv4.ControlMessage{Src: ip.AsSlice(), IfIndex: path.ifIndex}).Marshal()
		} else {
			control = (&ipv6.ControlMessage{Src: ip.AsSlice(), IfIndex: path.ifIndex}).Marshal()
		}
	}
	return func(b []byte) error {
		var n int
		var err error
		if len(control) == 0 {
			n, err = l.WriteToUDPAddrPort(b, path.Client)
		} else {
			n, _, err = l.WriteMsgUDPAddrPort(b, control, path.Client)
		}
		if err == nil && n != len(b) {
			return io.ErrShortWrite
		}
		return err
	}
}
