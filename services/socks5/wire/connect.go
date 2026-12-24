// Package wire implements the SOCKS5 parent handshake shared by SOCKS and SPS.
package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"github.com/shadowsocks/go-shadowsocks2/socks"

	"goproxy/utils"
)

// A parent may return a domain (including a numeric-looking domain) or IPv4
// mapped into IPv6. Keep ATYP and the address bytes together through the reply.
type boundAddr struct{ socks.Addr }

func (boundAddr) Network() string { return "tcp" }

func Negotiate(conn net.Conn, user, pass string) error {
	greeting := []byte{5, 1, 0}
	if user != "" || pass != "" {
		if len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
			return fmt.Errorf("SOCKS5 credentials must each contain 1 to 255 bytes")
		}
		greeting = []byte{5, 2, 0, 2}
	}
	if err := utils.WriteFull(conn, greeting); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply[0] != 5 {
		return fmt.Errorf("invalid SOCKS5 greeting version %d", reply[0])
	}
	if reply[1] == 0 {
		return nil
	}
	if reply[1] != 2 || user == "" {
		return fmt.Errorf("SOCKS5 parent selected an unoffered method %d", reply[1])
	}
	request := append([]byte{1, byte(len(user))}, user...)
	request = append(request, byte(len(pass)))
	if err := utils.WriteFull(conn, append(request, pass...)); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply != [2]byte{1, 0} {
		return fmt.Errorf("SOCKS5 parent authentication failed")
	}
	return nil
}

func Connect(conn net.Conn, address []byte, port uint16, user, pass string) (net.Addr, error) {
	if err := Negotiate(conn, user, pass); err != nil {
		return nil, err
	}
	packet := append([]byte{5, 1, 0}, address...)
	if err := utils.WriteFull(conn, binary.BigEndian.AppendUint16(packet, port)); err != nil {
		return nil, err
	}
	addr, err := readBound(conn)
	if err != nil {
		return nil, err
	}
	return boundAddr{addr}, nil
}

// UDPAssociate preserves a domain-valued relay address for the dialer's DNS
// policy. A wildcard refers to the SOCKS server, even behind another proxy.
func UDPAssociate(conn net.Conn, server, user, pass string) (string, error) {
	return UDPAssociateAddr(conn, server, user, pass, nil)
}

// UDPAssociateAddr sends a SOCKS5 UDP ASSOCIATE request declaring clientAddr
// when provided (required by strict RFC 1928 servers such as goproxy v15.2
// without --udp-compat), falling back to 0.0.0.0:0 otherwise.
func UDPAssociateAddr(conn net.Conn, server, user, pass string, clientAddr net.Addr) (string, error) {
	if err := Negotiate(conn, user, pass); err != nil {
		return "", err
	}
	req := []byte{5, 3, 0}
	if ua, ok := clientAddr.(*net.UDPAddr); ok && ua != nil && ua.Port > 0 && ua.Port <= 65535 {
		if ip4 := ua.IP.To4(); ip4 != nil {
			req = append(req, socks.AtypIPv4)
			req = append(req, ip4...)
			req = binary.BigEndian.AppendUint16(req, uint16(ua.Port))
		} else if ip16 := ua.IP.To16(); ip16 != nil {
			req = append(req, socks.AtypIPv6)
			req = append(req, ip16...)
			req = binary.BigEndian.AppendUint16(req, uint16(ua.Port))
		} else {
			req = append(req, socks.AtypIPv4, 0, 0, 0, 0, 0, 0)
		}
	} else {
		req = append(req, socks.AtypIPv4, 0, 0, 0, 0, 0, 0)
	}
	if err := utils.WriteFull(conn, req); err != nil {
		return "", err
	}
	addr, err := readBound(conn)
	if err != nil {
		return "", err
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil || port == "0" {
		return "", fmt.Errorf("invalid SOCKS5 UDP relay address")
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host, _, err = net.SplitHostPort(server)
		if err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(host, port), nil
}

func readBound(conn net.Conn) (socks.Addr, error) {
	var reply [3]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[2] != 0 {
		return nil, fmt.Errorf("invalid SOCKS5 reply header")
	}
	if reply[1] != 0 {
		return nil, fmt.Errorf("SOCKS5 parent returned %d", reply[1])
	}
	var prefix [2]byte
	if _, err := io.ReadFull(conn, prefix[:1]); err != nil {
		return nil, err
	}
	start := prefix[:1]
	if prefix[0] == socks.AtypDomainName {
		if _, err := io.ReadFull(conn, prefix[1:]); err != nil {
			return nil, err
		}
		if prefix[1] == 0 {
			return nil, fmt.Errorf("empty SOCKS5 bound domain")
		}
		start = prefix[:]
	}
	// ReadAddr includes the port. Validate the length first so a malformed
	// domain fails immediately, then give the decoder the original wire bytes.
	return socks.ReadAddr(io.MultiReader(bytes.NewReader(start), conn))
}

// WriteReply accepts a bound address from Connect or a local TCP/UDP socket.
func WriteReply(conn net.Conn, code byte, bound net.Addr) error {
	header := []byte{5, code, 0}
	var ip net.IP
	var port int
	switch addr := bound.(type) {
	case boundAddr:
		return utils.WriteFull(conn, append(header, addr.Addr...))
	case *net.TCPAddr:
		ip, port = addr.IP, addr.Port
	case *net.UDPAddr:
		ip, port = addr.IP, addr.Port
	}
	switch {
	case ip.To4() != nil:
		header = append(header, socks.AtypIPv4)
		header = append(header, ip.To4()...)
	case ip.To16() != nil:
		header = append(header, socks.AtypIPv6)
		header = append(header, ip.To16()...)
	default:
		header = append(header, socks.AtypIPv4, 0, 0, 0, 0)
	}
	return utils.WriteFull(conn, binary.BigEndian.AppendUint16(header, uint16(port)))
}
