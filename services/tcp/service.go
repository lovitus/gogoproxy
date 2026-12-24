package tcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"goproxy/filter"
	"goproxy/lb"
	"goproxy/services/udp"
	"goproxy/transport"
	"goproxy/utils"
)

// Config holds parameters for the TCP proxy service.
type Config struct {
	LocalTLSSingle       bool
	LocalWS, ParentWS    utils.WSCipherConfig
	LocalTCPS            utils.StreamCipherConfig
	ParentTCPS           utils.StreamCipherConfig
	LocalAddrs           []string
	LocalType            string // tcp | tls
	IsTLS                bool   // local side TLS (alternative flag)
	CertFile             string
	KeyFile              string
	CertBytes            []byte
	KeyBytes             []byte
	CABytes              []byte
	ParentAddrs          []string
	ParentType           string // tcp | tls | udp
	ParentTLSSingle      bool
	EncryptKey           string
	Compress             bool
	LocalEncryptKey      string
	ParentEncryptKey     string
	LocalCompress        bool
	ParentCompress       bool
	KCPKey               string
	KCPConfig            *transport.KCPConfig
	Timeout              time.Duration
	MaxConns             int64
	MaxConnsRate         int64
	RateLimit            int64
	IPRate               int64
	PortRate             int64
	TrafficURL           string
	TrafficMode          string
	TrafficInterval      time.Duration
	FastGlobal           bool
	IPAllowFile          string
	IPDenyFile           string
	LBMethod             string
	LBTimeout            time.Duration
	LBRetryTime          time.Duration
	LBOnlyHA             bool
	LBDisableHealthCheck bool
	BindListen           bool
	BindIPs              []string
	BindRefresh          time.Duration
	Jumper               string
	LockPort             bool
}

// Service implements TCP port forwarding.
type Service struct {
	lifecycle    sync.Mutex
	stopped      bool
	workers      sync.WaitGroup
	kcpSessions  transport.KCPSessionPool
	cfg          Config
	lners        []net.Listener
	balancer     *lb.Balancer
	ipFilt       *filter.IPFilter
	connRate     *utils.ConnRateLimiter
	byteRate     *utils.KeyedByteRateLimiter
	portConn     *utils.KeyedConcurrentLimiter
	bindSelector *utils.BindSelector
	cancel       context.CancelFunc
}

func New(cfg Config) (*Service, error) {
	jumper, err := utils.ParseParentJumper(cfg.Jumper, cfg.ParentType)
	if err != nil {
		return nil, err
	}
	if len(cfg.ParentAddrs) == 0 {
		return nil, fmt.Errorf("tcp requires at least one parent address")
	}
	if cfg.MaxConns < 0 || cfg.MaxConnsRate < 0 || cfg.RateLimit < 0 || cfg.IPRate < 0 || cfg.PortRate < 0 {
		return nil, fmt.Errorf("tcp connection and rate limits cannot be negative")
	}
	if !lb.ValidMethod(lb.Method(cfg.LBMethod)) {
		return nil, fmt.Errorf("invalid load-balance method %q", cfg.LBMethod)
	}
	if err := utils.ValidateTrafficMode(cfg.TrafficMode); err != nil {
		return nil, err
	}
	s := &Service{
		cfg:          cfg,
		connRate:     utils.NewConnRateLimiter(cfg.MaxConnsRate),
		byteRate:     utils.NewKeyedByteRateLimiter(),
		portConn:     utils.NewKeyedConcurrentLimiter(cfg.MaxConns),
		bindSelector: utils.NewBindSelector(cfg.BindListen, cfg.BindIPs, cfg.BindRefresh),
	}
	if err := s.bindSelector.Validate(); err != nil {
		return nil, err
	}
	s.ipFilt = filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile)
	if len(cfg.ParentAddrs) > 0 {
		method := lb.Method(cfg.LBMethod)
		if method == "" {
			method = lb.RoundRobin
		}
		s.balancer = lb.NewWithProbe(cfg.ParentAddrs, method, false, cfg.LBOnlyHA,
			cfg.LBRetryTime, cfg.LBTimeout, lb.ProbeRoute{
				Parent:             s.parentTransport(),
				Jumper:             jumper,
				Bind:               s.bindSelector,
				Listeners:          cfg.LocalAddrs,
				MirrorPort:         len(cfg.LocalAddrs) > 1 && !cfg.LockPort,
				DisableHealthCheck: cfg.LBDisableHealthCheck,
			})
	}
	return s, nil
}

func (s *Service) Start(ctx context.Context) (startErr error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.cancel != nil || s.stopped {
		return fmt.Errorf("tcp service already started or stopped")
	}
	defer func() {
		if startErr != nil {
			s.stopLocked()
		}
	}()
	if len(s.cfg.LocalAddrs) == 0 {
		return fmt.Errorf("tcp requires at least one local listen address")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel

	localType := s.cfg.LocalType
	if s.cfg.IsTLS {
		localType = "tls"
	}
	localKey := s.cfg.LocalEncryptKey
	if localKey == "" {
		localKey = s.cfg.EncryptKey
	}
	localCompress := s.cfg.LocalCompress || s.cfg.Compress
	lOpts := transport.Options{
		TLSSingle:  s.cfg.LocalTLSSingle,
		WSCipher:   s.cfg.LocalWS,
		TCPSCipher: s.cfg.LocalTCPS,
		Type:       localType,
		CertFile:   s.cfg.CertFile,
		KeyFile:    s.cfg.KeyFile,
		CertBytes:  s.cfg.CertBytes,
		KeyBytes:   s.cfg.KeyBytes,
		CABytes:    s.cfg.CABytes,
		EncryptKey: localKey,
		Compress:   localCompress,
		KCPKey:     s.cfg.KCPKey,
		KCPConfig:  s.cfg.KCPConfig,
		Timeout:    s.cfg.Timeout,
	}
	lner, err := transport.NewListener(lOpts)
	if err != nil {
		return fmt.Errorf("tcp listener: %w", err)
	}

	for _, addr := range s.cfg.LocalAddrs {
		ln, err := lner.Listen(ctx, addr)
		if err != nil {
			return fmt.Errorf("tcp listen %s: %w", addr, err)
		}
		s.lners = append(s.lners, ln)
	}
	for _, ln := range s.lners {
		utils.Info("tcp proxy listening on %s", ln.Addr())
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.acceptLoop(ctx, ln)
		}()
	}
	context.AfterFunc(ctx, s.Stop)
	return nil
}

func (s *Service) Stop() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	s.stopLocked()
}

func (s *Service) stopLocked() {
	if s.stopped {
		return
	}
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	for _, ln := range s.lners {
		ln.Close()
	}
	s.kcpSessions.Close()
	s.workers.Wait()
	utils.FlushGlobalTraffic(s.cfg.TrafficURL, "")
	s.balancer.Close()
}

func (s *Service) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var netErr net.Error
			utils.Warn("tcp accept: %v", err)
			if !errors.As(err, &netErr) || !netErr.Temporary() {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !s.connRate.Allow() {
			conn.Close()
			continue
		}
		if !s.ipFilt.Allow(conn.RemoteAddr().String()) {
			conn.Close()
			continue
		}
		limiter := s.portConn.Get(ln.Addr().String())
		if !limiter.TryAcquire() {
			conn.Close()
			continue
		}
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			defer limiter.Release()
			s.relay(ctx, conn)
		}()
	}
}

func (s *Service) relay(ctx context.Context, client net.Conn) {
	defer client.Close()

	// Determine target address
	var targetAddr string
	var selected *lb.Upstream
	if s.balancer != nil {
		up := s.balancer.Select(client.RemoteAddr().String(), "")
		if up == nil {
			utils.Warn("tcp: no upstream available")
			return
		}
		targetAddr = s.targetAddr(up.Addr, client.LocalAddr().String())
		selected = up
		up.AddConn(1)
		defer up.AddConn(-1)
	} else {
		utils.Warn("tcp: no parent configured")
		return
	}
	source, err := s.bindSelector.SelectForPeer(client.LocalAddr().String(), cmp.Or(s.cfg.Jumper, targetAddr))
	if err != nil {
		utils.Warn("tcp: %v", err)
		return
	}
	if s.cfg.ParentType == "udp" {
		s.relayUDP(ctx, client, targetAddr, source, selected)
		return
	}

	pOpts := s.parentTransport()
	pOpts.LocalIP = source
	target, err := selected.Dial(ctx, pOpts, targetAddr)
	if err != nil {
		utils.Warn("tcp: dial %s: %v", targetAddr, err)
		return
	}
	defer target.Close()

	utils.Debug("tcp relay: %s <-> %s", client.RemoteAddr(), targetAddr)
	totalLimiter, releaseTotal := s.acquireTotalLimiter(client.RemoteAddr().String(), client.LocalAddr().String())
	defer releaseTotal()
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "tcp",
		ClientAddr:    client.RemoteAddr().String(),
		ServerAddr:    client.LocalAddr().String(),
		TargetAddr:    "",
		OutLocalAddr:  utils.ConnAddr(target, true),
		OutRemoteAddr: utils.ConnAddr(target, false),
		Upstream:      targetAddr,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	up, down := utils.RelayContext(ctx, client, target, s.cfg.RateLimit, totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) parentTransport() transport.Options {
	return transport.Options{
		Type: s.cfg.ParentType, WSCipher: s.cfg.ParentWS,
		TCPSCipher: s.cfg.ParentTCPS,
		CertFile:   s.cfg.CertFile, KeyFile: s.cfg.KeyFile, CertBytes: s.cfg.CertBytes, KeyBytes: s.cfg.KeyBytes, CABytes: s.cfg.CABytes,
		TLSSingle:  s.cfg.ParentTLSSingle,
		EncryptKey: s.cfg.ParentEncryptKey, Compress: s.cfg.ParentCompress,
		KCPKey: s.cfg.KCPKey, KCPConfig: s.cfg.KCPConfig, KCPSessions: &s.kcpSessions,
		Timeout: s.cfg.Timeout, Jumper: s.cfg.Jumper,
	}
}

func (s *Service) relayUDP(ctx context.Context, client net.Conn, targetAddr, localIP string, selected *lb.Upstream) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	totalLimiter, releaseTotal := s.acquireTotalLimiter(client.RemoteAddr().String(), client.LocalAddr().String())
	defer releaseTotal()
	uploadLimiter := utils.NewByteRateLimiter(s.cfg.RateLimit)
	downloadLimiter := utils.NewByteRateLimiter(s.cfg.RateLimit)
	var traffic *utils.TrafficCounter
	var trafficOnce sync.Once
	var delivered atomic.Int64
	var writeMu sync.Mutex
	replyWindow := s.cfg.Timeout
	if replyWindow <= 0 {
		replyWindow = 10 * time.Second
	}
	read := func() (string, []byte, error) {
		source, payload, err := utils.ReadAddressedUDPFrame(client, udp.SourceAddressLimit)
		if err == nil {
			_, err = netip.ParseAddrPort(source)
		}
		return source, payload, err
	}
	_ = udp.ServeFlows(ctx, replyWindow, read, func(ctx context.Context, source string) (*udp.Flow, error) {
		started := time.Now()
		peer, err := utils.DialUDPFrom(ctx, targetAddr, localIP, s.cfg.Timeout)
		if err != nil {
			if ctx.Err() == nil {
				selected.Observe(0, false)
			}
			return nil, err
		}
		firstReply := sync.OnceFunc(func() { selected.Observe(time.Since(started), true) })
		trafficOnce.Do(func() {
			traffic = utils.NewTrafficCounter(utils.TrafficReport{
				URL: s.cfg.TrafficURL, Service: "tcp", ClientAddr: client.RemoteAddr().String(),
				ServerAddr: client.LocalAddr().String(), OutLocalAddr: peer.LocalAddr().String(),
				OutRemoteAddr: peer.RemoteAddr().String(), Upstream: targetAddr,
			}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
		})
		return &udp.Flow{
			Peer: peer, Upload: uploadLimiter, Download: downloadLimiter, Total: totalLimiter,
			AddBytes: func(n int64) { delivered.Add(n); traffic.Add(n) },
			Reply: func(body []byte) error {
				firstReply()
				writeMu.Lock()
				defer writeMu.Unlock()
				_ = client.SetWriteDeadline(time.Now().Add(replyWindow))
				err := utils.WriteAddressedUDPFrame(client, source, body, udp.SourceAddressLimit)
				if err != nil {
					cancel()
				}
				return err
			},
		}, nil
	})
	traffic.Finish(delivered.Load())
}

func (s *Service) acquireTotalLimiter(clientAddr, listenerAddr string) (*utils.ByteRateLimiter, func()) {
	srcIP, _, _ := net.SplitHostPort(clientAddr)
	switch {
	case s.cfg.IPRate > 0 && srcIP != "":
		return s.byteRate.Acquire("ip:"+srcIP, s.cfg.IPRate)
	case s.cfg.PortRate > 0 && listenerAddr != "":
		return s.byteRate.Acquire("port:"+listenerAddr, s.cfg.PortRate)
	default:
		return nil, func() {}
	}
}

func (s *Service) targetAddr(parentAddr, localAddr string) string {
	if s.cfg.LockPort || len(s.cfg.LocalAddrs) <= 1 {
		return parentAddr
	}
	host, port, err := net.SplitHostPort(parentAddr)
	if err != nil {
		return parentAddr
	}
	_, localPort, err := net.SplitHostPort(localAddr)
	if err != nil || localPort == "" {
		return parentAddr
	}
	if port == "0" || port != localPort {
		return net.JoinHostPort(host, localPort)
	}
	return parentAddr
}
