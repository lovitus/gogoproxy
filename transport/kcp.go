package transport

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"goproxy/utils"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/crypto/pbkdf2"
)

// KCPConfig holds KCP tuning parameters matching goproxy's documented --kcp-* flags.
type KCPConfig struct {
	Key          string
	Crypt        string // aes, aes-128, aes-192, salsa20, blowfish, twofish, cast5, 3des, tea, xtea, xor, sm4, none
	Mode         string // fast3, fast2, fast, normal, manual
	MTU          int
	SndWnd       int
	RcvWnd       int
	DataShard    int
	ParityShard  int
	DSCP         int
	NoComp       bool // v15.2 ListenKCP0 only; the service smux transport ignores it.
	AckNodelay   bool
	NoDelay      int
	Interval     int
	Resend       int
	NoCongestion int
	SockBuf      int
	KeepAlive    int
}

func defaultKCPConfig(key string) KCPConfig {
	return KCPConfig{
		Key:          key,
		Crypt:        "aes",
		Mode:         "fast",
		MTU:          1350,
		SndWnd:       1024,
		RcvWnd:       1024,
		DataShard:    10,
		ParityShard:  3,
		DSCP:         0,
		NoComp:       false,
		NoDelay:      0,
		Interval:     50,
		Resend:       0,
		NoCongestion: 0,
		SockBuf:      4194304,
		KeepAlive:    10,
	}
}

func DefaultKCPConfig(key string) KCPConfig {
	return defaultKCPConfig(key)
}

// ApplyKCPMode fills NoDelay/Interval/Resend/NoCongestion from cfg.Mode unless manual.
func ApplyKCPMode(cfg *KCPConfig) {
	applyKCPMode(cfg)
}

// ValidateKCPConfig checks KCP tuning bounds.
func ValidateKCPConfig(cfg KCPConfig) error {
	return validateKCPConfig(cfg)
}

func applyKCPMode(cfg *KCPConfig) {
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "fast3":
		cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion = 1, 10, 2, 1
	case "fast2":
		cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion = 1, 20, 2, 1
	case "fast":
		cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion = 0, 30, 2, 1
	case "normal":
		cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion = 0, 40, 2, 1
	case "manual", "":
	default:
		cfg.Mode = "fast"
		cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion = 0, 30, 2, 1
	}
}

type kcpDialer struct {
	cfg      KCPConfig
	resolver *utils.DNSResolver
	pool     *KCPSessionPool
	local    netip.Addr
	timeout  time.Duration
}

func newKCPDialer(opts Options) (Dialer, error) {
	cfg := defaultKCPConfig(opts.KCPKey)
	if opts.KCPConfig != nil {
		cfg = *opts.KCPConfig
	}
	applyKCPMode(&cfg)
	if err := validateKCPConfig(cfg); err != nil {
		return nil, err
	}
	local, err := utils.SourceIP(opts.LocalIP)
	if err != nil {
		return nil, fmt.Errorf("KCP local address: %w", err)
	}
	pool := opts.KCPSessions
	if pool == nil {
		pool = &KCPSessionPool{}
	}
	return &kcpDialer{cfg: cfg, resolver: opts.dnsResolver(), pool: pool, local: local, timeout: transportTimeout(opts.Timeout)}, nil
}

func (d *kcpDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	remote, err := d.resolver.ResolveUDPAddr(ctx, addr, d.local)
	if err != nil {
		return nil, err
	}
	return d.pool.open(ctx, kcpRoute{d.cfg, remote, d.local})
}

type kcpRoute struct {
	cfg    KCPConfig
	remote netip.AddrPort
	local  netip.Addr
}

func (r kcpRoute) connect(ctx context.Context) (*smux.Session, error) {
	block, err := newKCPBlock(r.cfg)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if r.remote.Addr().Is6() {
		network = "udp6"
	}
	bind := ":0"
	if r.local.IsValid() {
		bind = net.JoinHostPort(r.local.String(), "0")
	}
	var conversation uint32
	if err := binary.Read(rand.Reader, binary.LittleEndian, &conversation); err != nil {
		return nil, err
	}
	packet, err := (&net.ListenConfig{}).ListenPacket(ctx, network, bind)
	if err != nil {
		return nil, err
	}
	conn, err := kcp.NewConn4(conversation, net.UDPAddrFromAddrPort(r.remote), block,
		r.cfg.DataShard, r.cfg.ParityShard, true, packet)
	if err != nil {
		_ = packet.Close()
		return nil, err
	}
	if err := applyKCPConn(conn, r.cfg); err != nil {
		_ = conn.Close()
		return nil, err
	}
	session, err := smux.Client(conn, kcpMuxConfig(r.cfg))
	if err != nil {
		_ = conn.Close()
	}
	return session, err
}

type kcpListener struct {
	cfg    KCPConfig
	packet net.PacketConn
}

func newKCPListener(opts Options) (Listener, error) {
	cfg := defaultKCPConfig(opts.KCPKey)
	if opts.KCPConfig != nil {
		cfg = *opts.KCPConfig
	}
	applyKCPMode(&cfg)
	if err := validateKCPConfig(cfg); err != nil {
		return nil, err
	}
	return &kcpListener{cfg: cfg, packet: opts.ListenerPacket}, nil
}

func validateKCPConfig(cfg KCPConfig) error {
	if cfg.SndWnd <= 0 || cfg.RcvWnd <= 0 || cfg.SndWnd > 1<<20 || cfg.RcvWnd > 1<<20 {
		return fmt.Errorf("kcp window sizes must be between 1 and %d", 1<<20)
	}
	if cfg.DataShard < 0 || cfg.ParityShard < 0 || cfg.DataShard > 255-cfg.ParityShard {
		return fmt.Errorf("kcp shard counts must be non-negative and total at most 255")
	}
	minMTU := 50
	if cfg.DataShard > 0 && cfg.ParityShard > 0 {
		// All supported block methods use a 20-byte nonce/checksum header.
		// FEC adds eight bytes; at least one payload byte must fit.
		minMTU = kcp.IKCP_OVERHEAD + 20 + 8 + 1
	}
	if cfg.MTU < minMTU || cfg.MTU > 1500 {
		return fmt.Errorf("kcp mtu must be between %d and 1500 for these shard settings", minMTU)
	}
	if cfg.Interval < 0 || cfg.Resend < 0 || cfg.NoDelay < 0 || cfg.NoCongestion < 0 {
		return fmt.Errorf("kcp timing parameters must be non-negative")
	}
	if cfg.SockBuf < 0 || cfg.SockBuf > 1<<30 {
		return fmt.Errorf("kcp socket buffer must be between 0 and %d", 1<<30)
	}
	if cfg.DSCP < 0 || cfg.DSCP > 63 {
		return fmt.Errorf("kcp dscp must be between 0 and 63")
	}
	if cfg.KeepAlive < 0 || int64(cfg.KeepAlive) > int64((1<<63-1)/(3*time.Second)) {
		return fmt.Errorf("kcp keepalive is out of range")
	}
	return nil
}

func (l *kcpListener) Listen(_ context.Context, addr string) (net.Listener, error) {
	block, err := newKCPBlock(l.cfg)
	if err != nil {
		return nil, err
	}
	var ln *kcp.Listener
	if l.packet == nil {
		ln, err = kcp.ListenWithOptions(addr, block, l.cfg.DataShard, l.cfg.ParityShard)
	} else {
		ln, err = kcp.ServeConn(block, l.cfg.DataShard, l.cfg.ParityShard, l.packet)
	}
	if err != nil {
		return nil, fmt.Errorf("kcp listen %s: %w", addr, err)
	}
	if err := applyKCPListener(ln, l.cfg); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return newKCPMuxListener(ln, l.cfg), nil
}

func newKCPBlock(cfg KCPConfig) (kcp.BlockCrypt, error) {
	return NewKCPBlockWithSalt(cfg.Crypt, []byte(cfg.Key), []byte(cfg.Key))
}

// NewKCPBlockWithSalt derives a KCP block cipher from key and salt for any of the 13 supported methods.
func NewKCPBlockWithSalt(crypt string, key, salt []byte) (kcp.BlockCrypt, error) {
	pass := pbkdf2.Key(key, salt, 4096, 32, sha1.New)
	switch strings.ToLower(strings.TrimSpace(crypt)) {
	case "aes", "":
		return kcp.NewAESBlockCrypt(pass[:32])
	case "aes-128":
		return kcp.NewAESBlockCrypt(pass[:16])
	case "aes-192":
		return kcp.NewAESBlockCrypt(pass[:24])
	case "salsa20":
		return kcp.NewSalsa20BlockCrypt(pass[:32])
	case "blowfish":
		return kcp.NewBlowfishBlockCrypt(pass[:32])
	case "twofish":
		return kcp.NewTwofishBlockCrypt(pass[:32])
	case "cast5":
		return kcp.NewCast5BlockCrypt(pass[:16])
	case "3des", "tripledes":
		return kcp.NewTripleDESBlockCrypt(pass[:24])
	case "tea":
		return kcp.NewTEABlockCrypt(pass[:16])
	case "xtea":
		return kcp.NewXTEABlockCrypt(pass[:16])
	case "xor", "simplexor":
		return kcp.NewSimpleXORBlockCrypt(pass)
	case "sm4":
		return kcp.NewSM4BlockCrypt(pass[:16])
	case "none", "noop":
		return kcp.NewNoneBlockCrypt(pass)
	default:
		return nil, fmt.Errorf("unsupported kcp crypt method %q", crypt)
	}
}

func configureKCPSession(conn *kcp.UDPSession, cfg KCPConfig) error {
	conn.SetStreamMode(true)
	conn.SetWriteDelay(false)
	conn.SetNoDelay(cfg.NoDelay, cfg.Interval, cfg.Resend, cfg.NoCongestion)
	conn.SetWindowSize(cfg.SndWnd, cfg.RcvWnd)
	if !conn.SetMtu(cfg.MTU) {
		return fmt.Errorf("apply kcp mtu %d", cfg.MTU)
	}
	conn.SetACKNoDelay(cfg.AckNodelay)
	return nil
}

func applyKCPConn(conn *kcp.UDPSession, cfg KCPConfig) error {
	if err := configureKCPSession(conn, cfg); err != nil {
		return err
	}
	if err := conn.SetDSCP(cfg.DSCP); err != nil {
		return fmt.Errorf("apply kcp dscp: %w", err)
	}
	if err := conn.SetReadBuffer(cfg.SockBuf); err != nil {
		return fmt.Errorf("apply kcp read buffer: %w", err)
	}
	if err := conn.SetWriteBuffer(cfg.SockBuf); err != nil {
		return fmt.Errorf("apply kcp write buffer: %w", err)
	}
	return nil
}

func applyKCPListener(ln *kcp.Listener, cfg KCPConfig) error {
	if err := ln.SetReadBuffer(cfg.SockBuf); err != nil {
		return fmt.Errorf("apply kcp listener read buffer: %w", err)
	}
	if err := ln.SetWriteBuffer(cfg.SockBuf); err != nil {
		return fmt.Errorf("apply kcp listener write buffer: %w", err)
	}
	if err := ln.SetDSCP(cfg.DSCP); err != nil {
		return fmt.Errorf("apply kcp listener dscp: %w", err)
	}
	return nil
}
