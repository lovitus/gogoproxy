package socksudp

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	packetio "github.com/sagernet/sing/common/bufio"

	"goproxy/ss"
	"goproxy/utils"
)

// Outbound opens a connected datagram socket to a destination or a parent
// SOCKS server's advertised relay, following the same first-hop policy.
type Outbound struct {
	Jumper   *url.URL
	Resolver *utils.DNSResolver
}

func (r Outbound) Validate() error {
	if r.Jumper != nil {
		switch r.Jumper.Scheme {
		case "socks5", "socks5s", "socks5h", "ss":
		default:
			return fmt.Errorf("--jumper scheme %q cannot relay UDP datagrams", r.Jumper.Scheme)
		}
	}
	return nil
}

// Associate takes ownership of the parent control connection, including on
// error. Use the logical parent for wildcard replies received via a jumper.
func (r Outbound) Associate(ctx context.Context, control net.Conn, server, user, pass, source string, timeout time.Duration) (*Association, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var prebound *net.UDPConn
	defer func() {
		if prebound != nil {
			_ = prebound.Close()
		}
	}()
	if r.Jumper == nil {
		switch peer := control.RemoteAddr().(type) {
		case *net.TCPAddr:
			server = peer.String()
		case *net.UDPAddr:
			server = peer.String()
		}
		var bindIP net.IP
		if source != "" {
			ip, err := utils.SourceIP(source)
			if err != nil {
				_ = control.Close()
				return nil, err
			}
			if ip.IsValid() {
				bindIP = net.IP(ip.AsSlice())
			}
		} else {
			switch local := control.LocalAddr().(type) {
			case *net.TCPAddr:
				if local.IP != nil && !local.IP.IsUnspecified() {
					bindIP = local.IP
				}
			case *net.UDPAddr:
				if local.IP != nil && !local.IP.IsUnspecified() {
					bindIP = local.IP
				}
			}
		}
		if bindIP != nil {
			if ip4 := bindIP.To4(); ip4 != nil {
				bindIP = ip4
			}
			if conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0}); err == nil {
				prebound = conn
			}
		}
	}
	var clientAddr net.Addr
	if prebound != nil {
		clientAddr = prebound.LocalAddr()
	}
	return associateAddr(ctx, control, server, user, pass, clientAddr, func(ctx context.Context, relay string) (net.Conn, error) {
		if prebound != nil {
			firstHop, err := r.Resolver.ResolveAddrFrom(ctx, relay, source)
			if err != nil {
				return nil, err
			}
			remote, err := net.ResolveUDPAddr("udp", firstHop)
			if err != nil {
				return nil, err
			}
			local := prebound.LocalAddr().(*net.UDPAddr)
			sameFamily := (local.IP.To4() != nil) == (remote.IP.To4() != nil)
			if sameFamily {
				conn := prebound
				prebound = nil
				return &peerUDPConn{UDPConn: conn, remote: remote}, nil
			}
			_ = prebound.Close()
			prebound = nil
		}
		return r.Dial(ctx, relay, source, timeout)
	})
}

type peerUDPConn struct {
	*net.UDPConn
	remote *net.UDPAddr
}

func (c *peerUDPConn) Read(b []byte) (int, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(b)
		if err != nil {
			return 0, err
		}
		if addr != nil && addr.Port == c.remote.Port && addr.IP.Equal(c.remote.IP) {
			return n, nil
		}
	}
}

func (c *peerUDPConn) Write(b []byte) (int, error) {
	return c.UDPConn.WriteToUDP(b, c.remote)
}

func (c *peerUDPConn) RemoteAddr() net.Addr {
	return c.remote
}

func (r Outbound) Dial(ctx context.Context, target, source string, timeout time.Duration) (net.Conn, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialUDP := func(ctx context.Context, addr string) (net.Conn, error) {
		firstHop, err := r.Resolver.ResolveAddrFrom(ctx, addr, source)
		if err != nil {
			return nil, err
		}
		return utils.DialUDPFrom(ctx, firstHop, source, timeout)
	}
	jumper := r.Jumper
	if jumper == nil {
		return dialUDP(ctx, target)
	}
	header, err := ss.AddrBytes(target)
	if err != nil {
		return nil, err
	}
	user := jumper.User.Username()
	pass, _ := jumper.User.Password()
	if jumper.Scheme == "ss" {
		spec, err := ss.NewCipherSpec(user, pass)
		if err != nil {
			return nil, err
		}
		conn, err := dialUDP(ctx, jumper.Host)
		if err != nil {
			return nil, err
		}
		encrypted, err := ss.WrapPacketConn(packetio.NewUnbindPacketConn(conn), spec)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return &ssDatagram{Conn: packetio.NewBindPacketConn(encrypted, conn.RemoteAddr()), target: target, header: header}, nil
	}
	assoc, err := dialAssociation(ctx, jumper.Host, timeout, user, pass, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" {
			return utils.DialJumperEndpoint(ctx, jumper, timeout, source, r.Resolver)
		}
		return dialUDP(ctx, addr)
	})
	if err != nil {
		return nil, err
	}
	return &socksDatagram{Association: assoc, target: target}, nil
}

type socksDatagram struct {
	*Association
	target string
}

func (c *socksDatagram) Write(p []byte) (int, error) { return c.WriteTo(p, c.target) }
func (c *socksDatagram) RemoteAddr() net.Addr        { return c.packet.RemoteAddr() }
func (c *socksDatagram) Read(p []byte) (int, error) {
	n, from, err := c.ReadFrom(p)
	if err == nil && !sameDatagramPeer(c.target, from) {
		return 0, fmt.Errorf("unexpected SOCKS5 UDP response source")
	}
	return n, err
}

type ssDatagram struct {
	net.Conn
	target string
	header []byte
}

func (c *ssDatagram) Write(p []byte) (int, error) {
	if len(p) > maxUDPPayloadSize-len(c.header) {
		return 0, fmt.Errorf("Shadowsocks UDP payload too large")
	}
	packet := make([]byte, 0, len(c.header)+len(p))
	packet = append(packet, c.header...)
	packet = append(packet, p...)
	n, err := c.Conn.Write(packet)
	if err != nil {
		return 0, err
	}
	if n != len(packet) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *ssDatagram) Read(p []byte) (int, error) {
	var packet [65535]byte
	n, err := c.Conn.Read(packet[:])
	if err != nil {
		return 0, err
	}
	from, body, err := ss.SplitPacket(packet[:n])
	if err != nil {
		return 0, err
	}
	if !sameDatagramPeer(c.target, from) {
		return 0, fmt.Errorf("unexpected Shadowsocks UDP response source")
	}
	if len(body) > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, body), nil
}

func sameDatagramPeer(target, from string) bool {
	want, port, err := net.SplitHostPort(target)
	got, sourcePort, fromErr := net.SplitHostPort(from)
	if err != nil || fromErr != nil || port != sourcePort {
		return false
	}
	wantIP, gotIP := net.ParseIP(want), net.ParseIP(got)
	if wantIP != nil {
		return wantIP.Equal(gotIP)
	}
	// A domain resolved at the jumper may come back as an IP address.
	return gotIP != nil || strings.EqualFold(strings.TrimSuffix(want, "."), strings.TrimSuffix(got, "."))
}
