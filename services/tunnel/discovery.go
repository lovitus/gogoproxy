package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xtaci/smux"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"goproxy/p2p"
	"goproxy/transport"
)

// v15.2 accepts a bare discovery port or :port and keeps the bridge host.
func discoveryAddress(bridge, port string) (string, error) {
	if port == "" {
		return bridge, nil
	}
	host, _, err := net.SplitHostPort(bridge)
	if err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(strings.Trim(port, ":"), 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("invalid P2P discovery port %q", port)
	}
	return net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
}

func (b *Bridge) serveDiscovery(conn net.PacketConn) {
	// One extra byte distinguishes the probe from a longer, truncated packet.
	var packet [6]byte
	for {
		n, source, err := conn.ReadFrom(packet[:])
		if err != nil {
			return
		}
		b.answerDiscovery(conn, packet[:n], source)
	}
}

func (b *Bridge) answerDiscovery(conn net.PacketConn, data []byte, source net.Addr) bool {
	if string(data) != "hello" {
		return false
	}
	if b.ipFilt.Allow(source.String()) {
		_, _ = conn.WriteTo([]byte(source.String()), source)
	}
	return true
}

// Leave ReadMsgUDP out of the method set so batch reads cannot bypass discovery.
type udpSocket interface {
	net.Conn
	net.PacketConn
	syscall.Conn
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

type discoverySocket struct {
	udpSocket
	bridge *Bridge
}

func (s *discoverySocket) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, addr, err := s.udpSocket.ReadFrom(buf)
		if err != nil || !s.bridge.answerDiscovery(s.udpSocket, buf[:n], addr) {
			return n, addr, err
		}
	}
}

func (s *discoverySocket) SetDSCP(dscp int) error {
	// x/net needs the underlying UDPConn to configure the socket family.
	v4 := ipv4.NewConn(s.udpSocket).SetTOS(dscp << 2)
	v6 := ipv6.NewConn(s.udpSocket).SetTrafficClass(dscp << 2)
	if v4 != nil && v6 != nil {
		return errors.Join(v4, v6)
	}
	return nil
}

type bridgeUDPListener struct {
	net.Listener
	packet net.PacketConn
}

func (l *bridgeUDPListener) Close() error {
	return errors.Join(l.Listener.Close(), l.packet.Close())
}

func (b *Bridge) listenTransport(ctx context.Context, opts transport.Options) (_ net.Listener, err error) {
	var packet net.PacketConn
	if b.cfg.P2P && (opts.Type == "kcp" || opts.Type == "quic") {
		packet, err = (&net.ListenConfig{}).ListenPacket(ctx, "udp", b.cfg.ListenAddr)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				_ = packet.Close()
			}
		}()
		bound := packet.LocalAddr().String()
		discovery, err := discoveryAddress(bound, b.cfg.P2PPort)
		if err != nil {
			return nil, err
		}
		opts.ListenerPacket = packet
		if discovery == bound {
			opts.ListenerPacket = &discoverySocket{packet.(*net.UDPConn), b}
		}
	}
	factory, err := transport.NewListener(opts)
	if err != nil {
		return nil, err
	}
	listener, err := factory.Listen(ctx, b.cfg.ListenAddr)
	if err == nil && packet != nil {
		listener = &bridgeUDPListener{listener, packet}
	}
	return listener, err
}

type directConfig struct {
	bridge    string
	key       [16]byte
	sharedUDP bool
}

func newDirectConfig(bridge, port, transportType, passphrase, keyFile string) (directConfig, error) {
	address, err := discoveryAddress(bridge, port)
	if err != nil {
		return directConfig{}, err
	}
	key, err := p2p.MuxKey(passphrase, keyFile)
	if err != nil {
		return directConfig{}, err
	}
	return directConfig{bridge: address, key: key, sharedUDP: port == "" && (transportType == "kcp" || transportType == "quic")}, nil
}

func (cfg directConfig) establish(ctx context.Context, control net.Conn, reader io.Reader, dial, paired bool, timeout time.Duration) (_ *p2p.MuxSession, _ *smux.Stream, supportsPairing bool, err error) {
	puncher, err := p2p.Prepare(0)
	if err != nil {
		return nil, nil, false, err
	}
	defer func() {
		if err != nil {
			_ = puncher.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = puncher.Close() })
	defer stop()
	mapped, err := puncher.DiscoverBridgeAddr(ctx, cfg.bridge, p2pSTUNTimeout(timeout))
	var timeoutErr net.Error
	if cfg.sharedUDP && errors.As(err, &timeoutErr) && timeoutErr.Timeout() && ctx.Err() == nil {
		// Older bridges do not answer discovery on their UDP transport port.
		mapped = puncher.AdvertiseAddrWithSTUN(cfg.bridge, "", p2pSTUNTimeout(timeout))
	} else if err != nil {
		return nil, nil, false, fmt.Errorf("bridge address discovery: %w", err)
	}
	deadline := time.Now().Add(timeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := control.SetDeadline(deadline); err != nil {
		return nil, nil, false, err
	}
	// Only answer a pairing-aware flow ID with this prefix. A native v15.2
	// server always receives the original numeric endpoint.
	if !dial && paired {
		mapped = pairedAddressPrefix + mapped
	}
	if err := writeFields(control, nil, mapped); err != nil {
		return nil, nil, false, err
	}
	peer, err := readField(reader)
	if err != nil {
		return nil, nil, false, err
	}
	if dial && paired {
		peer, paired = strings.CutPrefix(peer, pairedAddressPrefix)
	}
	session, first, err := puncher.OpenMuxSession(ctx, peer, cfg.key, dial, timeout)
	if err != nil {
		return nil, nil, false, err
	}
	if !stop() || ctx.Err() != nil {
		_ = session.Close()
		return nil, nil, false, ctx.Err()
	}
	return session, first, paired, nil
}
