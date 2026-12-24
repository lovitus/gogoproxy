// Package p2p provides UDP hole-punching via STUN for peer-to-peer connectivity.
//
// Usage:
//  1. Both peers discover their public (reflexive) address using STUN.
//  2. Exchange reflexive addresses via an out-of-band signalling channel.
//  3. Call HolePunch to establish a direct UDP path.
//
// The result is a *net.UDPConn that is "connected" to the peer's reflexive
// address and can be used for bidirectional UDP or wrapped with smux for
// a stream-multiplexed net.Conn.
package p2p

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"goproxy/internal/stunaddr"
	"goproxy/transport"

	"github.com/pion/stun/v4"
	kcp "github.com/xtaci/kcp-go/v5"
)

const defaultSTUN = "stun.l.google.com:19302"

var (
	ping = []byte("goproxy-p2p-ping")
	pong = []byte("goproxy-p2p-pong")
)

// MappedAddr holds the STUN-discovered reflexive address of the local host.
type MappedAddr struct {
	IP   net.IP
	Port int
}

func (m MappedAddr) String() string {
	return net.JoinHostPort(m.IP.String(), strconv.Itoa(m.Port))
}

// DiscoverAddr queries a STUN server to find the public (reflexive) address of
// the local host. If stunServer is empty, Google's public STUN is used.
func DiscoverAddr(stunServer string) (*MappedAddr, error) {
	puncher, err := Prepare(0)
	if err != nil {
		return nil, err
	}
	defer puncher.Close()
	return puncher.DiscoverAddr(stunServer, 0)
}

// HolePunch performs UDP hole-punching toward peerAddr (host:port).
// It returns a net.Conn bound to localPort that writes to and reads from the
// peer address while preserving the same UDP socket/NAT mapping used for the
// punch.
//
// Both sides must call HolePunch simultaneously (coordinate via signalling).
func HolePunch(localPort int, peerAddr string, timeout time.Duration) (net.Conn, error) {
	puncher, err := Prepare(localPort)
	if err != nil {
		return nil, err
	}
	conn, err := puncher.Punch(peerAddr, timeout)
	if err != nil {
		puncher.Close() //nolint:errcheck
		return nil, err
	}
	return conn, nil
}

type Puncher struct {
	conn *net.UDPConn
}

func Prepare(localPort int) (*Puncher, error) {
	laddr := &net.UDPAddr{Port: localPort}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp :%d: %w", localPort, err)
	}
	return &Puncher{conn: conn}, nil
}

func (p *Puncher) LocalAddr() net.Addr {
	if p == nil || p.conn == nil {
		return nil
	}
	return p.conn.LocalAddr()
}

func (p *Puncher) LocalAddrString() string {
	if addr := p.LocalAddr(); addr != nil {
		return addr.String()
	}
	return ""
}

func (p *Puncher) AdvertiseAddr(peerAddr string) string {
	if p == nil || p.conn == nil {
		return ""
	}
	local := p.conn.LocalAddr().(*net.UDPAddr)
	ip := local.IP
	if ip == nil || ip.IsUnspecified() {
		host, _, err := net.SplitHostPort(peerAddr)
		if err == nil {
			probe, err := net.Dial("udp4", net.JoinHostPort(host, "9"))
			if err == nil {
				if udpAddr, ok := probe.LocalAddr().(*net.UDPAddr); ok {
					ip = udpAddr.IP
				}
				probe.Close()
			}
		}
	}
	if ip == nil || ip.IsUnspecified() {
		ip = net.ParseIP("127.0.0.1")
	}
	return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", local.Port))
}

func (p *Puncher) AdvertiseAddrWithSTUN(peerAddr, stunServer string, timeout time.Duration) string {
	if shouldUseSTUN(peerAddr) {
		if mapped, err := p.DiscoverAddr(stunServer, timeout); err == nil {
			return mapped.String()
		}
	}
	return p.AdvertiseAddr(peerAddr)
}

// DiscoverBridgeAddr uses the same UDP socket for v15.2 discovery and the
// subsequent direct connection. Only the selected bridge can supply a reply.
func (p *Puncher) DiscoverBridgeAddr(ctx context.Context, bridge string, timeout time.Duration) (string, error) {
	if p == nil || p.conn == nil {
		return "", net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host, service, err := net.SplitHostPort(bridge)
	if err != nil {
		return "", err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid P2P discovery port %q", service)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IPv4 address for P2P bridge %q", host)
	}
	peer := netip.AddrPortFrom(ips[0].Unmap(), uint16(port))
	deadline, _ := ctx.Deadline()
	response, err := p.probe(ctx, peer, "hello", "", deadline)
	if err != nil {
		return "", err
	}
	endpoint, err := mappedEndpoint(response)
	if err != nil {
		return "", fmt.Errorf("invalid mapped address from P2P bridge: %w", err)
	}
	return endpoint.String(), nil
}

func (p *Puncher) DiscoverAddr(stunServer string, timeout time.Duration) (*MappedAddr, error) {
	if p == nil || p.conn == nil {
		return nil, fmt.Errorf("p2p puncher is closed")
	}
	if stunServer == "" {
		stunServer = defaultSTUN
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	raddr, err := net.ResolveUDPAddr("udp4", stunServer)
	if err != nil {
		return nil, fmt.Errorf("resolve stun %s: %w", stunServer, err)
	}
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 1500)
	var lastErr error
	defer p.conn.SetReadDeadline(time.Time{}) //nolint:errcheck

	for time.Now().Before(deadline) {
		if _, err := p.conn.WriteToUDP(req.Raw, raddr); err != nil {
			return nil, fmt.Errorf("stun write %s: %w", stunServer, err)
		}
		for time.Now().Before(deadline) {
			wait := time.Until(deadline)
			if wait > 250*time.Millisecond {
				wait = 250 * time.Millisecond
			}
			if wait <= 0 {
				break
			}
			p.conn.SetReadDeadline(time.Now().Add(wait)) //nolint:errcheck
			n, addr, err := p.conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break
				}
				return nil, fmt.Errorf("stun receive: %w", err)
			}
			if addr == nil || addr.String() != raddr.String() || !stun.IsMessage(buf[:n]) {
				continue
			}
			msg := stun.New()
			if err := stun.Decode(buf[:n], msg); err != nil {
				lastErr = err
				continue
			}
			if msg.TransactionID != req.TransactionID {
				continue
			}
			switch msg.Type {
			case stun.BindingError:
				var code stun.ErrorCodeAttribute
				if err := code.GetFrom(msg); err != nil {
					return nil, fmt.Errorf("invalid STUN error response: %w", err)
				}
				return nil, fmt.Errorf("STUN server returned error %d", code.Code)
			case stun.BindingSuccess:
				mapped, err := stunaddr.IPv4(msg, stun.AttrXORMappedAddress)
				if err != nil {
					return nil, fmt.Errorf("STUN mapped address: %w", err)
				}
				return &MappedAddr{IP: mapped.IP, Port: mapped.Port}, nil
			default:
				continue
			}
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("stun request: %w", lastErr)
	}
	return nil, fmt.Errorf("stun request: %w", os.ErrDeadlineExceeded)
}

func shouldUseSTUN(peerAddr string) bool {
	host, _, err := net.SplitHostPort(peerAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host != "localhost"
	}
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
}

func (p *Puncher) Close() error {
	if p == nil || p.conn == nil {
		return nil
	}
	return p.conn.Close()
}

func (p *Puncher) Punch(peerAddr string, timeout time.Duration) (*Conn, error) {
	if p == nil || p.conn == nil {
		return nil, fmt.Errorf("p2p puncher is closed")
	}
	raddr, err := net.ResolveUDPAddr("udp4", peerAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve peer %s: %w", peerAddr, err)
	}
	conn := p.conn

	if timeout == 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)

	// Send pings until we get a pong back (or timeout).
	conn.SetDeadline(deadline) //nolint:errcheck
	stop := make(chan struct{})
	done := make(chan struct{})
	var stopOnce sync.Once
	stopPings := func() {
		stopOnce.Do(func() {
			close(stop)
			<-done
		})
	}
	go func() {
		defer close(done)
		for time.Now().Before(deadline) {
			select {
			case <-stop:
				return
			default:
			}
			conn.WriteToUDP(ping, raddr) //nolint:errcheck
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()
	defer stopPings()

	buf := make([]byte, 64)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("hole-punch read: %w", err)
		}
		if addr.String() != raddr.String() {
			continue
		}
		msg := buf[:n]
		if string(msg) == string(ping) {
			// Acknowledge
			conn.WriteToUDP(pong, raddr) //nolint:errcheck
			stopPings()
			conn.SetDeadline(time.Time{}) //nolint:errcheck
			return &Conn{UDPConn: conn, remote: raddr}, nil
		}
		if string(msg) == string(pong) {
			stopPings()
			conn.SetDeadline(time.Time{}) //nolint:errcheck
			return &Conn{UDPConn: conn, remote: raddr}, nil
		}
	}
}

func (p *Puncher) PunchKCP(peerAddr, key string, conv uint32, timeout time.Duration) (net.Conn, error) {
	cfg := transport.DefaultKCPConfig(key)
	cfg.Mode = "fast2"
	return p.PunchKCPConfig(peerAddr, cfg, conv, timeout)
}

func (p *Puncher) PunchKCPConfig(peerAddr string, cfg transport.KCPConfig, conv uint32, timeout time.Duration) (net.Conn, error) {
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	transport.ApplyKCPMode(&cfg)
	if err := transport.ValidateKCPConfig(cfg); err != nil {
		return nil, err
	}
	if _, err := transport.NewKCPBlockWithSalt(cfg.Crypt, []byte(cfg.Key), []byte(kcpKeySalt)); err != nil {
		return nil, err
	}
	conn, err := p.Punch(peerAddr, timeout)
	if err != nil {
		return nil, err
	}
	if conv == 0 {
		conv = ConversationID(conn.LocalAddr().String(), conn.RemoteAddr().String(), cfg.Key)
	}
	session, err := newKCPSessionWithConfig(conn, cfg, conv)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &punchedSession{UDPSession: session, socket: conn, timeout: timeout}, nil
}

// A successful PunchKCP transfers both the session and its borrowed socket.
type punchedSession struct {
	*kcp.UDPSession
	socket  *Conn
	timeout time.Duration
	once    sync.Once
	err     error
}

func (s *punchedSession) WaitForDelivery(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.UDPSession.WaitForDelivery(ctx)
}

func (s *punchedSession) Close() error {
	s.once.Do(func() {
		s.err = errors.Join(s.UDPSession.Close(), s.socket.Close())
	})
	return s.err
}

type Conn struct {
	*net.UDPConn
	remote *net.UDPAddr
	mux    bool
}

func (c *Conn) Read(b []byte) (int, error) {
	for {
		n, addr, err := c.UDPConn.ReadFromUDP(b)
		if err != nil {
			return n, err
		}
		if addr.Port != c.remote.Port || addr.Zone != c.remote.Zone || !addr.IP.Equal(c.remote.IP) {
			continue
		}
		if c.mux {
			if string(b[:n]) == muxPunch {
				continue
			}
			return n, nil
		}
		if string(b[:n]) == string(ping) {
			if _, err := c.Write(pong); err != nil {
				return 0, err
			}
			continue
		}
		if string(b[:n]) != string(pong) {
			return n, nil
		}
	}
}

func (c *Conn) Write(b []byte) (int, error) {
	return c.UDPConn.WriteToUDP(b, c.remote)
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.remote
}

func NewKCPConn(conn *Conn, key string, conv uint32) (net.Conn, error) {
	session, err := newKCPSession(conn, key, conv)
	if err != nil {
		return nil, err
	}
	return session, nil
}

func newKCPSession(conn *Conn, key string, conv uint32) (*kcp.UDPSession, error) {
	cfg := transport.DefaultKCPConfig(key)
	cfg.Mode = "fast2"
	return newKCPSessionWithConfig(conn, cfg, conv)
}

func newKCPSessionWithConfig(conn *Conn, cfg transport.KCPConfig, conv uint32) (*kcp.UDPSession, error) {
	if conn == nil || conn.UDPConn == nil || conn.remote == nil {
		return nil, fmt.Errorf("nil p2p connection")
	}
	transport.ApplyKCPMode(&cfg)
	if err := transport.ValidateKCPConfig(cfg); err != nil {
		return nil, err
	}
	if conv == 0 {
		conv = ConversationID(conn.LocalAddr().String(), conn.RemoteAddr().String(), cfg.Key)
	}
	block, err := transport.NewKCPBlockWithSalt(cfg.Crypt, []byte(cfg.Key), []byte(kcpKeySalt))
	if err != nil {
		return nil, err
	}
	sess, err := kcp.NewConn4(conv, conn.remote, block, cfg.DataShard, cfg.ParityShard, false, filteredPacketConn{conn})
	if err != nil {
		return nil, err
	}
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	sess.SetNoDelay(cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion)
	sess.SetWindowSize(cfg.SndWnd, cfg.RcvWnd)
	if !sess.SetMtu(cfg.MTU) {
		_ = sess.Close()
		return nil, fmt.Errorf("apply kcp mtu %d", cfg.MTU)
	}
	sess.SetACKNoDelay(cfg.AckNodelay)
	return sess, nil
}

func ConversationID(a, b, key string) uint32 {
	parts := []string{a, b}
	sort.Strings(parts)
	sum := crc32.ChecksumIEEE([]byte(parts[0] + "|" + parts[1] + "|" + key))
	if sum == 0 {
		return 1
	}
	return sum
}

type filteredPacketConn struct {
	// Expose only the connected I/O methods. A raw socket or ReadMsgUDP
	// would let platform batch I/O bypass Conn.Read's peer and ping handling.
	net.Conn
}

func (c filteredPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c filteredPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return c.Write(b)
}
