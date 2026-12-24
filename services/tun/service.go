// Package tun forwards traffic from a sing-tun device directly or through SOCKS5.
package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"goproxy/services/socks5/wire"
	"goproxy/socksudp"
	"goproxy/utils"

	singtun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	S "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/shadowsocks/go-shadowsocks2/socks"
)

type Config struct {
	Name         string
	Inet4Address string
	Inet6Address string
	MTU          uint32
	AutoRoute    bool
	Stack        string
	Socks5Proxy  string
	UDPTimeout   time.Duration
}

type Service struct {
	cfg       Config
	options   singtun.Options
	proxyAddr string
	proxyUser string
	proxyPass string

	mu      sync.Mutex
	stopped bool
	cancel  context.CancelFunc
	device  *device
	stack   singtun.Stack
}

// The stack must receive the concrete native Tun to discover its platform
// interfaces. Routing is activated after the stack is ready to service it.
type device struct {
	native   singtun.Tun
	control  control.Func
	activate func() error
	close    func() error
}

func New(cfg Config) (*Service, error) {
	if cfg.MTU == 0 {
		cfg.MTU = 9000
	}
	if cfg.MTU < 68 || cfg.MTU > 65535 || cfg.Inet6Address != "" && cfg.MTU < 1280 {
		return nil, fmt.Errorf("invalid TUN MTU %d", cfg.MTU)
	}
	if cfg.UDPTimeout < 0 {
		return nil, fmt.Errorf("negative TUN UDP timeout")
	}
	if cfg.UDPTimeout == 0 {
		cfg.UDPTimeout = time.Minute
	}
	if cfg.Name == "" {
		cfg.Name = singtun.CalculateInterfaceName("")
	}
	switch cfg.Stack {
	case "", "gvisor", "mixed", "system":
	default:
		return nil, fmt.Errorf("unsupported TUN stack %q", cfg.Stack)
	}
	proxyAddr, proxyUser, proxyPass, err := parseSocks5Proxy(cfg.Socks5Proxy)
	if err != nil {
		return nil, err
	}
	opts, err := optionsForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Service{
		cfg:       cfg,
		options:   opts,
		proxyAddr: proxyAddr,
		proxyUser: proxyUser,
		proxyPass: proxyPass,
	}, nil
}

func parseSocks5Proxy(raw string) (addr, user, pass string, err error) {
	if raw == "" {
		return "", "", "", nil
	}
	target := raw
	if strings.Contains(raw, "://") || strings.Contains(raw, "@") {
		parseInput := raw
		if !strings.Contains(raw, "://") {
			parseInput = "socks5://" + raw
		}
		u, parseErr := url.Parse(parseInput)
		if parseErr != nil {
			return "", "", "", fmt.Errorf("invalid TUN SOCKS5 upstream %q: %w", raw, parseErr)
		}
		if u.Scheme != "socks5" && u.Scheme != "socks" {
			return "", "", "", fmt.Errorf("unsupported TUN SOCKS5 upstream scheme %q", u.Scheme)
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return "", "", "", fmt.Errorf("TUN SOCKS5 upstream must not include path, query, or fragment")
		}
		if u.User != nil {
			var hasPass bool
			user = u.User.Username()
			pass, hasPass = u.User.Password()
			if !hasPass || len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
				return "", "", "", fmt.Errorf("TUN SOCKS5 credentials must each contain 1 to 255 bytes")
			}
		}
		target = u.Host
	}
	host, port, splitErr := net.SplitHostPort(target)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if splitErr != nil || host == "" || portErr != nil || n == 0 {
		return "", "", "", fmt.Errorf("TUN SOCKS5 upstream requires [socks5://][user:pass@]host:port")
	}
	return net.JoinHostPort(host, port), user, pass, nil
}

func optionsForConfig(cfg Config) (singtun.Options, error) {
	v4, v6, err := parseAddresses(cfg.Inet4Address, cfg.Inet6Address)
	if err != nil {
		return singtun.Options{}, err
	}
	return singtun.Options{
		Name: cfg.Name, MTU: cfg.MTU, Inet4Address: v4, Inet6Address: v6,
		AutoRoute: cfg.AutoRoute, StrictRoute: cfg.AutoRoute, DNSMode: singtun.DNSModeDisabled,
		InterfaceFinder: control.NewDefaultInterfaceFinder(), Logger: logger.NOP(),
	}, nil
}

func parseAddresses(inet4, inet6 string) ([]netip.Prefix, []netip.Prefix, error) {
	var v4, v6 []netip.Prefix
	if inet4 != "" {
		p, err := netip.ParsePrefix(inet4)
		if err != nil || !p.Addr().Is4() {
			return nil, nil, fmt.Errorf("invalid TUN IPv4 prefix %q", inet4)
		}
		v4 = []netip.Prefix{p}
	}
	if inet6 != "" {
		p, err := netip.ParsePrefix(inet6)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("invalid TUN IPv6 prefix %q", inet6)
		}
		v6 = []netip.Prefix{p}
	}
	if len(v4)+len(v6) == 0 {
		return nil, nil, fmt.Errorf("TUN requires an IPv4 or IPv6 prefix")
	}
	return v4, v6, nil
}

func (s *Service) Start(parent context.Context) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.cancel != nil {
		return fmt.Errorf("TUN service already started or stopped")
	}
	if err := parent.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	defer func() {
		if err != nil {
			err = errors.Join(err, s.closeLocked())
		}
	}()
	opts := s.options
	s.device, err = openDevice(&opts)
	if err != nil {
		return fmt.Errorf("create TUN %q: %w", opts.Name, err)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: s.device.control}
	if dialer.Control != nil {
		// Bootstrap hostnames (including the SOCKS relay) on the same egress.
		dnsDialer := *dialer
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: dnsDialer.DialContext}
	}
	h := &tunHandler{
		cfg:       s.cfg,
		proxyAddr: s.proxyAddr,
		proxyUser: s.proxyUser,
		proxyPass: s.proxyPass,
		dialer:    dialer,
	}
	s.stack, err = singtun.NewStack(s.cfg.Stack, singtun.StackOptions{
		Context: ctx, Tun: s.device.native, TunOptions: opts, UDPTimeout: s.cfg.UDPTimeout,
		UDPFiltering: singtun.NATFilteringAddressAndPortDependent,
		Handler:      h, Logger: opts.Logger, InterfaceFinder: opts.InterfaceFinder,
	})
	if err != nil {
		return fmt.Errorf("create TUN stack: %w", err)
	}
	if err := s.stack.Start(); err != nil {
		return fmt.Errorf("start TUN stack: %w", err)
	}
	if err := s.device.activate(); err != nil {
		return fmt.Errorf("activate TUN %q: %w", opts.Name, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	context.AfterFunc(ctx, s.Stop)
	utils.Info("TUN %s ready", opts.Name)
	return nil
}

func (s *Service) closeLocked() error {
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	var err error
	if s.stack != nil {
		err = s.stack.Close()
	}
	if s.device != nil {
		err = errors.Join(err, s.device.close())
	}
	return err
}

func (s *Service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		if err := s.closeLocked(); err != nil {
			utils.Warn("TUN shutdown: %v", err)
		}
	}
}

type tunHandler struct {
	cfg       Config
	proxyAddr string
	proxyUser string
	proxyPass string
	dialer    *net.Dialer
}

func (h *tunHandler) JudgeFlow(_ uint8, _, dst netip.AddrPort, _ []byte) singtun.FlowVerdict {
	if dst.Addr().Is4() && h.cfg.Inet4Address == "" || dst.Addr().Is6() && h.cfg.Inet6Address == "" {
		return singtun.FlowVerdict{Action: singtun.ActionDrop}
	}
	return singtun.FlowVerdict{Action: singtun.ActionAccept}
}

// DNS follows the selected outbound like other traffic. sing-tun calls
// NewDNSPacket only for an explicit ActionHijackDNS verdict.
func (*tunHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

func (h *tunHandler) dialTCP(ctx context.Context, dest M.Socksaddr) (net.Conn, error) {
	if h.proxyAddr == "" {
		return h.dialer.DialContext(ctx, "tcp", dest.String())
	}
	addr := socks.ParseAddr(dest.String())
	if addr == nil {
		return nil, fmt.Errorf("invalid TUN SOCKS5 destination %q", dest)
	}
	conn, err := h.dialer.DialContext(ctx, "tcp", h.proxyAddr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_, err = wire.Connect(conn, addr[:len(addr)-2], dest.Port, h.proxyUser, h.proxyPass)
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TUN SOCKS5 CONNECT to %s: %w", dest, err)
	}
	// CopyConn uses TCP CloseWrite to deliver the request FIN while it drains the reply.
	return conn, nil
}

func (h *tunHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _, dest M.Socksaddr, onClose N.CloseHandlerFunc) {
	dialCtx, cancel := context.WithTimeout(ctx, h.dialer.Timeout)
	out, err := h.dialTCP(dialCtx, dest)
	cancel()
	if err != nil {
		_ = N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	if err = N.ReportConnHandshakeSuccess(conn, out); err == nil {
		err = S.CopyConn(ctx, conn, out)
	} else {
		_ = out.Close()
		_ = conn.Close()
	}
	if onClose != nil {
		onClose(err)
	}
}

func (h *tunHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	var upstream N.PacketConn
	var err error
	if h.proxyAddr != "" {
		var a *socksudp.Association
		a, err = socksudp.DialAssociationAuthWithDialer(ctx, h.proxyAddr, h.proxyUser, h.proxyPass, h.dialer.Timeout, h.dialer)
		if err == nil {
			upstream = associationPackets{a}
		}
	} else {
		network := "udp4"
		if source.Addr.Is6() {
			network = "udp6"
		}
		lc := net.ListenConfig{Control: h.dialer.Control}
		var pc net.PacketConn
		pc, err = lc.ListenPacket(ctx, network, ":0")
		if err == nil {
			upstream = S.NewPacketConn(pc)
		}
	}
	if err != nil {
		_ = N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	if err = N.ReportPacketConnHandshakeSuccess(conn, S.NewNetPacketConn(upstream)); err != nil {
		_ = upstream.Close()
		_ = conn.Close()
	} else {
		err = S.CopyPacketConn(ctx, conn, upstream)
	}
	if onClose != nil {
		onClose(err)
	}
}

type associationPackets struct{ *socksudp.Association }

func (c associationPackets) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	n, addr, err := c.ReadFrom(b.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	b.Truncate(n)
	return M.ParseSocksaddr(addr), nil
}

func (c associationPackets) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	defer b.Release()
	_, err := c.WriteTo(b.Bytes(), dst.String())
	return err
}
