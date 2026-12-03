// Package stunaddr decodes endpoints returned to the IPv4 UDP clients.
package stunaddr

import (
	"fmt"
	"net"

	"github.com/pion/stun/v4"
)

// IPv4 reads a plain or XOR-mapped address and verifies it can identify a peer.
func IPv4(msg *stun.Message, attr stun.AttrType) (*net.UDPAddr, error) {
	value, err := msg.Get(attr)
	if err != nil {
		return nil, err
	}
	if err := stun.CheckSize(attr, len(value), 8); err != nil {
		return nil, fmt.Errorf("IPv4 STUN %s: %w", attr, err)
	}
	if value[1] != 1 {
		return nil, fmt.Errorf("STUN %s has a non-IPv4 address family", attr)
	}
	// The reserved byte is ignored on reception. Pion reads it as part of
	// the family, so normalize it without changing the received message.
	if value[0] != 0 {
		var normalized [8]byte
		copy(normalized[1:], value[1:])
		msg = &stun.Message{TransactionID: msg.TransactionID, Attributes: stun.Attributes{
			{Type: attr, Length: 8, Value: normalized[:]},
		}}
	}
	var addr stun.MappedAddress
	if attr == stun.AttrXORMappedAddress {
		err = (*stun.XORMappedAddress)(&addr).GetFrom(msg)
	} else {
		err = addr.GetFromAs(msg, attr)
	}
	if err != nil {
		return nil, fmt.Errorf("STUN %s: %w", attr, err)
	}
	if addr.Port == 0 || addr.IP.IsUnspecified() || addr.IP.IsMulticast() || addr.IP.Equal(net.IPv4bcast) {
		return nil, fmt.Errorf("STUN %s does not identify a unicast UDP endpoint", attr)
	}
	return &net.UDPAddr{IP: addr.IP, Port: addr.Port}, nil
}
