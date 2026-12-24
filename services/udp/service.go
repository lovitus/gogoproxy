package udp

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"goproxy/filter"
	"goproxy/lb"
	"goproxy/transport"
	"goproxy/utils"
)

type Config struct {
	LocalAddrs           []string
	ParentAddrs          []string
	ParentType           string
	CertFile             string
	KeyFile              string
	CertBytes            []byte
	KeyBytes             []byte
	CABytes              []byte
	EncryptKey           string
	Compress             bool
	KCPKey               string
	KCPConfig            *transport.KCPConfig
	Timeout              time.Duration
	GCInterval           time.Duration
	LBRetryTime          time.Duration
	LBDisableHealthCheck bool
	RateLimit            int64
	IPRate               int64
	PortRate             int64
	TrafficURL           string
	TrafficMode          string
	TrafficInterval      time.Duration
	FastGlobal           bool
	IPAllowFile          string
	IPDenyFile           string
	LockPort             bool
	BindListen           bool
	BindIPs              []string
	BindRefresh          time.Duration
}

type Service struct {
	cfg          Config
	balancer     *lb.Balancer
	ipFilt       *filter.IPFilter
	byteRate     *utils.KeyedByteRateLimiter
	bindSelector *utils.BindSelector
	kcpSessions  transport.KCPSessionPool
	dialer       transport.Dialer
	lifecycle    sync.Mutex
	workers      sync.WaitGroup
	cancel       context.CancelFunc
	stopped      bool
	listeners    []*utils.UDPListener
}

func New(cfg Config) (*Service, error) {
	if len(cfg.ParentAddrs) == 0 {
		return nil, fmt.Errorf("udp requires at least one parent address")
	}
	if cfg.RateLimit < 0 || cfg.IPRate < 0 || cfg.PortRate < 0 {
		return nil, fmt.Errorf("udp rate limits cannot be negative")
	}
	if cfg.Timeout < 0 || cfg.GCInterval < 0 || cfg.LBRetryTime < 0 {
		return nil, fmt.Errorf("udp timeouts cannot be negative")
	}
	if err := utils.ValidateTrafficMode(cfg.TrafficMode); err != nil {
		return nil, err
	}
	s := &Service{
		cfg: cfg, byteRate: utils.NewKeyedByteRateLimiter(),
		bindSelector: utils.NewBindSelector(cfg.BindListen, cfg.BindIPs, cfg.BindRefresh),
		ipFilt:       filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile),
	}
	if err := s.bindSelector.Validate(); err != nil {
		return nil, err
	}
	if cfg.ParentType != "" && cfg.ParentType != "udp" {
		var err error
		s.dialer, err = s.parentDialer("")
		if err != nil {
			return nil, err
		}
	}
	hasParent := false
	for _, raw := range cfg.ParentAddrs {
		host, _ := utils.SplitUpstreamWeight(raw)
		if strings.TrimSpace(host) != "" {
			hasParent = true
			break
		}
	}
	if !hasParent {
		return nil, fmt.Errorf("udp requires at least one non-empty parent address")
	}
	probeNet := "udp"
	if cfg.ParentType != "" && cfg.ParentType != "udp" {
		probeNet = "tcp"
	}
	s.balancer = lb.NewWithProbe(cfg.ParentAddrs, lb.RoundRobin, false, false,
		cfg.LBRetryTime, cfg.Timeout, lb.ProbeRoute{
			Network:            probeNet,
			Bind:               s.bindSelector,
			Listeners:          cfg.LocalAddrs,
			MirrorPort:         len(cfg.LocalAddrs) > 1 && !cfg.LockPort,
			InitiallyHealthy:   true,
			DisableHealthCheck: cfg.LBDisableHealthCheck,
		})
	return s, nil
}

func (s *Service) Start(ctx context.Context) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.cancel != nil || s.stopped {
		return fmt.Errorf("udp service already started or stopped")
	}
	if len(s.cfg.LocalAddrs) == 0 {
		return fmt.Errorf("udp requires at least one local listen address")
	}
	for _, addr := range s.cfg.LocalAddrs {
		l, err := utils.ListenUDPPackets(ctx, addr, s.cfg.BindListen || len(s.cfg.BindIPs) > 0)
		if err != nil {
			for _, opened := range s.listeners {
				_ = opened.Close()
			}
			s.listeners = nil
			return fmt.Errorf("udp listen %s: %w", addr, err)
		}
		s.listeners = append(s.listeners, l)
	}
	ctx, s.cancel = context.WithCancel(ctx)
	for _, l := range s.listeners {
		utils.Info("udp proxy listening on %s", l.LocalAddr())
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.serveUDP(ctx, l)
		}()
	}
	context.AfterFunc(ctx, s.Stop)
	return nil
}

func (s *Service) Stop() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.stopped {
		return
	}
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	for _, l := range s.listeners {
		_ = l.Close()
	}
	s.kcpSessions.Close()
	s.workers.Wait()
	s.balancer.Close()
	utils.FlushGlobalTraffic(s.cfg.TrafficURL, "")
}

func (s *Service) serveUDP(ctx context.Context, l *utils.UDPListener) {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	defer l.Close()
	bufPtr := udpPacketBufPool.Get().(*[]byte)
	defer udpPacketBufPool.Put(bufPtr)
	buf := *bufPtr
	read := func() (utils.UDPPacketAddr, []byte, error) {
		for {
			n, path, err := l.ReadPacket(buf)
			if err != nil {
				return path, nil, err
			}
			if s.ipFilt.Allow(path.String()) {
				return path, buf[:n], nil
			}
		}
	}
	err := ServeFlows(ctx, 0, read, func(ctx context.Context, path utils.UDPPacketAddr) (*Flow, error) {
		listener, client := path.Local.String(), path.String()
		up := s.balancer.Select(client, "")
		if up == nil {
			return nil, fmt.Errorf("udp: no upstream available")
		}
		parent := s.targetAddr(up.Addr, listener)
		peer, err := s.dial(ctx, parent, listener, client)
		if err != nil {
			return nil, err
		}
		report := utils.NewTrafficCounter(utils.TrafficReport{
			URL: s.cfg.TrafficURL, Service: "udp", ClientAddr: client, ServerAddr: listener,
			OutLocalAddr: peer.LocalAddr().String(), OutRemoteAddr: peer.RemoteAddr().String(), Upstream: parent,
		}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
		var key string
		var totalRate int64
		switch {
		case s.cfg.IPRate > 0:
			key, totalRate = "ip:"+path.Client.Addr().String(), s.cfg.IPRate
		case s.cfg.PortRate > 0:
			key, totalRate = "port:"+listener, s.cfg.PortRate
		}
		total, releaseTotal := s.byteRate.Acquire(key, totalRate)
		// A client's allowance covers both directions of its UDP flow.
		rate := utils.NewByteRateLimiter(s.cfg.RateLimit)
		return &Flow{
			Peer: peer, Reply: l.ReplyTo(path), Upload: rate, Download: rate, Total: total,
			IdleTimeout: s.cfg.GCInterval,
			AddBytes:    report.Add,
			Finish: func(n int64) {
				releaseTotal()
				report.Finish(n)
			},
		}, nil
	})
	if err != nil && ctx.Err() == nil {
		utils.Warn("udp listen %s: %v", l.LocalAddr(), err)
	}
}

func (s *Service) dial(ctx context.Context, parent, listener, client string) (net.Conn, error) {
	source, err := s.bindSelector.SelectForPeer(listener, parent)
	if err != nil {
		return nil, err
	}
	if s.dialer != nil {
		d := s.dialer
		if source != "" {
			d, err = s.parentDialer(source)
			if err != nil {
				return nil, err
			}
		}
		c, err := d.Dial(ctx, parent)
		if err != nil {
			return nil, err
		}
		return &framedPeer{Conn: c, source: client}, nil
	}
	return utils.DialUDPFrom(ctx, parent, source, s.cfg.Timeout)
}

func (s *Service) parentDialer(source string) (transport.Dialer, error) {
	cfg := s.cfg
	return transport.NewDialer(transport.Options{
		Type: cfg.ParentType, CertBytes: cfg.CertBytes, KeyBytes: cfg.KeyBytes, CABytes: cfg.CABytes,
		CertFile: cfg.CertFile, KeyFile: cfg.KeyFile, Timeout: cfg.Timeout,
		KCPKey: cfg.KCPKey, KCPConfig: cfg.KCPConfig, KCPSessions: &s.kcpSessions,
		EncryptKey: cfg.EncryptKey, Compress: cfg.Compress, LocalIP: source,
	})
}

func (s *Service) targetAddr(parentAddr, localAddr string) string {
	if s.cfg.LockPort || len(s.cfg.LocalAddrs) <= 1 {
		return parentAddr
	}
	host, _, err := net.SplitHostPort(parentAddr)
	if err != nil {
		return parentAddr
	}
	_, port, err := net.SplitHostPort(localAddr)
	if err != nil || port == "" {
		return parentAddr
	}
	return net.JoinHostPort(host, port)
}

type framedPeer struct {
	net.Conn
	source string
}

func (p *framedPeer) Write(b []byte) (int, error) {
	if err := utils.WriteAddressedUDPFrame(p.Conn, p.source, b, SourceAddressLimit); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *framedPeer) Read(b []byte) (int, error) {
	source, body, err := utils.ReadAddressedUDPFrame(p.Conn, SourceAddressLimit)
	if err != nil {
		return 0, err
	}
	if source != p.source {
		return 0, fmt.Errorf("UDP reply has a different source endpoint")
	}
	if len(body) > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, body), nil
}
