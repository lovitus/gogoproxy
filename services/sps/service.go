// Package sps implements SPS (protocol converter): accepts HTTP/SOCKS5/SS
// on one port and forwards through any supported upstream proxy type.
package sps

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"goproxy/auth"
	"goproxy/filter"
	"goproxy/geoip"
	"goproxy/geosite"
	"goproxy/lb"
	"goproxy/services/socks5/wire"
	"goproxy/socksudp"
	"goproxy/ss"
	"goproxy/transparent"
	"goproxy/transport"
	"goproxy/trojan"
	"goproxy/utils"
	"goproxy/vmess"
)

type Config struct {
	LocalTLSSingle    bool
	LocalWS, ParentWS utils.WSCipherConfig
	LocalTCPS         utils.StreamCipherConfig
	ParentTCPS        utils.StreamCipherConfig
	LocalAddrs        []string
	LocalBindIPs      []string
	LocalType         string
	CertFile          string
	KeyFile           string
	CertBytes         []byte
	KeyBytes          []byte
	CABytes           []byte
	ParentAddrs       []string
	ParentType        string // tcp | tls | kcp | ssh
	ParentProto       string // http | socks | ss
	ParentTLSSingle   bool
	SSHKnownHosts     string
	SSHHostKeySHA256  string
	EncryptKey        string
	Compress          bool
	LocalEncryptKey   string
	ParentEncryptKey  string
	LocalCompress     bool
	ParentCompress    bool
	ParentAuth        string
	KCPKey            string
	KCPConfig         *transport.KCPConfig
	Timeout           time.Duration
	HTTPHeaderBuffer  int
	HTTPHeaderTimeout time.Duration
	DisableProxyHost  bool
	MaxConns          int64
	MaxConnsRate      int64
	RateLimit         int64
	TrafficURL        string
	TrafficMode       string
	TrafficInterval   time.Duration
	FastGlobal        bool
	ControlURL        string
	ControlSleep      time.Duration
	ControlGzip       bool
	DNSAddresses      []string
	DNSTTL            time.Duration
	DNSInterface      string
	HostsFile         string
	IPAllowFile       string
	IPDenyFile        string
	IPLimitFile       string
	StopFile          string
	OnlyFile          string
	StopPortFile      string
	RewriteFile       string
	AuthFile          string
	AuthPairs         []string
	AuthURL           string
	AuthProxy         string
	AuthNoUser        bool
	AuthCache         time.Duration
	AuthFailCache     time.Duration
	SSMethod          string // SS cipher
	SSKey             string // SS password
	ParentSSMethod    string
	ParentSSKey       string
	DisableHTTP       bool
	DisableSocks      bool
	DisableSS         bool
	UDPEnabled        bool
	UDPFixed          bool
	UDPPort           int
	SSUDPEnabled      bool
	SSUDPAddr         string
	UDPCompat         bool
	UDPIdle           time.Duration
	UDPPortCache      bool
	UDPKeyRule        string
	Redir             bool
	SniffDomain       bool
	Luminati          bool
	LBMethod          string
	LBTimeout         time.Duration
	LBRetryTime       time.Duration
	LBOnlyHA          bool
	LBHashTarget      bool
	BindListen        bool
	BindIPs           []string
	BindRefresh       time.Duration
	Jumper            string
	GeoIPFile         string
	GeoSiteFile       string
	GeoCountry        string
}

type Service struct {
	kcpSessions         transport.KCPSessionPool
	cfg                 Config
	resolver            *utils.DNSResolver
	udpRoute            socksudp.Outbound
	lners               []net.Listener
	balancer            *lb.Balancer
	access              *filter.AccessFilter
	rewriter            *filter.Rewriter
	ipFilt              *filter.IPFilter
	geoIPReader         *geoip.Reader
	geoSiteList         *geosite.List
	authn               auth.Authenticator
	localCredentialAuth bool
	parentTakesUserPass bool
	mayCascadeUserPass  bool
	userLimit           *auth.UserConnLimiter
	ipLimit             *auth.UserConnLimiter
	connRate            *utils.ConnRateLimiter
	keyRate             *utils.KeyedConnRateLimiter
	byteRate            *utils.KeyedByteRateLimiter
	control             *utils.ControlManager
	fixedUDP            *socksudp.Relay
	udpAssocCache       *socksudp.AssociationCache
	connLimit           *utils.ConcurrentLimiter
	bindSelector        *utils.BindSelector
	loopGuard           *utils.ProxyLoopGuard
	ssUDPSlots          *socksudp.ExchangeSlots
	lifecycle           sync.Mutex
	workers             sync.WaitGroup
	ssListeners         []net.PacketConn
	stopped             bool
	cancel              context.CancelFunc
}

func New(cfg Config) (*Service, error) {
	if cfg.Luminati {
		return nil, errors.New("SPS --luminati is unsupported; use a standard HTTP CONNECT, SOCKS5, or Shadowsocks upstream")
	}
	jumper, err := utils.ParseJumperForUpstreams(cfg.Jumper, cfg.ParentType, cfg.ParentAddrs, func(addr, fallback string) (string, error) {
		ep, err := parseParentEndpoint(addr, cfg.ParentProto)
		if err != nil {
			return "", err
		}
		if ep.luminati {
			return "", errors.New("SPS upstream luminati mode is unsupported; use a standard HTTP CONNECT, SOCKS5, or Shadowsocks upstream")
		}
		return ep.TransportType(fallback), nil
	})
	if err != nil {
		return nil, err
	}
	parentProto := strings.ToLower(strings.TrimSpace(cfg.ParentProto))
	if parentProto != "" && parentProto != "http" && parentProto != "socks" && parentProto != "socks5" && parentProto != "ss" {
		return nil, fmt.Errorf("invalid SPS parent protocol %q", cfg.ParentProto)
	}
	if parentProto == "" {
		parentProto = "http"
	}
	if cfg.MaxConns < 0 || cfg.MaxConnsRate < 0 || cfg.RateLimit < 0 {
		return nil, fmt.Errorf("sps connection and rate limits cannot be negative")
	}
	if cfg.Timeout < 0 || cfg.UDPIdle < 0 {
		return nil, fmt.Errorf("sps timeouts cannot be negative")
	}
	if cfg.HTTPHeaderBuffer < 0 || cfg.HTTPHeaderTimeout < 0 {
		return nil, fmt.Errorf("sps HTTP header buffer and timeout cannot be negative")
	}
	if !lb.ValidMethod(lb.Method(cfg.LBMethod)) {
		return nil, fmt.Errorf("invalid load-balance method %q", cfg.LBMethod)
	}
	if err := utils.ValidateTrafficMode(cfg.TrafficMode); err != nil {
		return nil, err
	}
	if (cfg.SSMethod == "") != (cfg.SSKey == "") {
		return nil, fmt.Errorf("local Shadowsocks method and key must be configured together")
	}
	if cfg.SSMethod != "" && !cfg.DisableSS && !ss.Supported(cfg.SSMethod) {
		return nil, fmt.Errorf("unsupported local Shadowsocks method %q", cfg.SSMethod)
	}
	if cfg.SSUDPEnabled && (cfg.SSMethod == "" || cfg.SSKey == "") {
		return nil, fmt.Errorf("--ssudp requires a local Shadowsocks method and key")
	}
	if !cfg.Redir && cfg.DisableHTTP && cfg.DisableSocks && (cfg.DisableSS || cfg.SSMethod == "") {
		return nil, fmt.Errorf("all SPS protocols are disabled")
	}
	if cfg.Redir && runtime.GOOS != "linux" {
		return nil, fmt.Errorf("sps --redir requires Linux SO_ORIGINAL_DST support")
	}
	if cfg.Redir && (cfg.LocalType != "" && cfg.LocalType != "tcp" || cfg.EncryptKey != "" || cfg.LocalEncryptKey != "" || cfg.Compress || cfg.LocalCompress) {
		return nil, fmt.Errorf("sps --redir requires an unwrapped local TCP transport")
	}
	if cfg.UDPPort < 0 || cfg.UDPPort > 65535 {
		return nil, fmt.Errorf("udp port out of range: %d", cfg.UDPPort)
	}
	if err := socksudp.ValidateUDPKeyRule(cfg.UDPKeyRule); err != nil {
		return nil, err
	}
	if cfg.UDPPort > 0 {
		cfg.UDPEnabled = true
		cfg.UDPFixed = true
	}
	var parentTakesUserPass, mayCascadeUserPass bool
	for _, raw := range cfg.ParentAddrs {
		addr, _ := utils.SplitUpstreamWeight(raw)
		ep, err := parseParentEndpoint(addr, cfg.ParentProto)
		if err != nil {
			continue
		}
		if ep.luminati {
			return nil, errors.New("SPS upstream luminati mode is unsupported; use a standard HTTP CONNECT, SOCKS5, or Shadowsocks upstream")
		}
		if !ep.acceptsClientCredentials() {
			continue
		}
		parentTakesUserPass = true
		// The SOCKS greeting precedes the destination and parent selection.
		if !ep.present && cfg.ParentAuth == "" {
			mayCascadeUserPass = true
		}
	}
	resolver, err := utils.NewProxyDNSResolverWithHosts(cfg.DNSAddresses, cfg.DNSTTL, cfg.DNSInterface, cfg.HostsFile)
	if err != nil {
		return nil, err
	}
	udpRoute := socksudp.Outbound{Jumper: jumper, Resolver: resolver}
	if cfg.UDPEnabled || cfg.UDPFixed || cfg.SSUDPEnabled {
		if err := udpRoute.Validate(); err != nil {
			return nil, err
		}
	}
	s := &Service{
		cfg:          cfg,
		resolver:     udpRoute.Resolver,
		udpRoute:     udpRoute,
		userLimit:    auth.NewUserConnLimiter(),
		ipLimit:      auth.NewUserConnLimiter(),
		connRate:     utils.NewConnRateLimiter(cfg.MaxConnsRate),
		connLimit:    utils.NewConcurrentLimiter(cfg.MaxConns),
		keyRate:      utils.NewKeyedConnRateLimiter(),
		byteRate:     utils.NewKeyedByteRateLimiter(),
		control:      utils.NewControlManagerProxyGzip(cfg.ControlURL, cfg.ControlSleep, cfg.AuthProxy, cfg.ControlGzip),
		bindSelector: utils.NewBindSelector(cfg.BindListen, cfg.BindIPs, cfg.BindRefresh),
		ssUDPSlots:   socksudp.NewExchangeSlots(256),
	}
	if cfg.UDPPortCache {
		s.udpAssocCache = socksudp.NewAssociationCache(cfg.UDPIdle)
	}
	s.parentTakesUserPass = parentTakesUserPass
	s.mayCascadeUserPass = mayCascadeUserPass
	if err := s.bindSelector.Validate(); err != nil {
		return nil, err
	}
	s.loopGuard = utils.NewProxyLoopGuard(cfg.LocalBindIPs, s.bindSelector, s.resolver, cfg.Timeout)
	keepGeoIP := false
	defer func() {
		if !keepGeoIP && s.geoIPReader != nil {
			_ = s.geoIPReader.Close()
		}
	}()
	s.ipFilt = filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile)
	s.access = filter.NewAccessFilter(cfg.OnlyFile, cfg.StopFile, cfg.StopPortFile)
	rewriter, err := filter.LoadRewriter(cfg.RewriteFile)
	if err != nil {
		return nil, err
	}
	s.rewriter = rewriter
	if cfg.GeoIPFile != "" {
		gr, err := geoip.New(cfg.GeoIPFile)
		if err != nil {
			return nil, fmt.Errorf("geoip: %w", err)
		}
		s.geoIPReader = gr
	}
	if cfg.GeoSiteFile != "" {
		gl, err := geosite.New(cfg.GeoSiteFile)
		if err != nil {
			return nil, fmt.Errorf("geosite: %w", err)
		}
		s.geoSiteList = gl
	}

	credentialAuth := cfg.AuthURL != "" || cfg.AuthFile != "" || len(cfg.AuthPairs) > 0
	s.localCredentialAuth = credentialAuth
	var fileAuth *auth.FileAuth
	var staticAuth *auth.StaticAuth
	if cfg.AuthFile != "" {
		fa, err := auth.NewFileAuth(cfg.AuthFile)
		if err != nil {
			return nil, err
		}
		fileAuth = fa
	}
	if len(cfg.AuthPairs) > 0 {
		sa, err := auth.NewStaticAuthStrict(cfg.AuthPairs)
		if err != nil {
			if fileAuth != nil {
				_ = auth.Close(fileAuth)
			}
			return nil, fmt.Errorf("auth pair: %w", err)
		}
		staticAuth = sa
	}
	localAuth := auth.NewLocalAuth(fileAuth, staticAuth)
	var apiAuth auth.Authenticator
	if cfg.AuthURL != "" {
		apiAuth = auth.NewAPIAuthWithCacheProxy(cfg.AuthURL, 3*time.Second, cfg.AuthCache, cfg.AuthFailCache, cfg.AuthProxy)
	}
	if localAuth != nil || apiAuth != nil || cfg.IPLimitFile != "" {
		combined, err := auth.NewCompositeAuth(localAuth, apiAuth, cfg.IPLimitFile)
		if err != nil {
			_ = auth.Close(localAuth)
			_ = auth.Close(apiAuth)
			return nil, fmt.Errorf("ip-limit file: %w", err)
		}
		s.authn = combined
		if cfg.IPLimitFile != "" && !credentialAuth {
			s.cfg.AuthNoUser = true
		}
	}

	if len(cfg.ParentAddrs) > 0 {
		method := lb.Method(cfg.LBMethod)
		if method == "" {
			method = lb.RoundRobin
		}
		s.balancer = lb.NewWithProbe(cfg.ParentAddrs, method, cfg.LBHashTarget, cfg.LBOnlyHA,
			cfg.LBRetryTime, cfg.LBTimeout, lb.ProbeRoute{Jumper: jumper, Resolver: s.resolver,
				Bind: s.bindSelector, Listeners: cfg.LocalAddrs, Parent: s.parentTransport(), ProxyProtocol: parentProto})
	}
	s.control.SetInvalidator(func(user, ip string) { auth.InvalidateCache(s.authn, user, ip) })
	keepGeoIP = true
	return s, nil
}

func (s *Service) Start(ctx context.Context) (startErr error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.cancel != nil || s.stopped {
		return fmt.Errorf("sps service already started or stopped")
	}
	defer func() {
		if startErr != nil {
			s.stopLocked()
		}
	}()
	if len(s.cfg.LocalAddrs) == 0 {
		return fmt.Errorf("sps requires at least one local listen address")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	if s.cfg.UDPEnabled && s.cfg.UDPFixed {
		relay, err := listenFixedUDP(s.cfg.LocalAddrs, s.cfg.UDPPort, s.cfg.UDPCompat)
		if err != nil {
			return fmt.Errorf("sps SOCKS5 UDP listen: %w", err)
		}
		s.fixedUDP = relay
	}

	localKey := s.cfg.LocalEncryptKey
	if localKey == "" {
		localKey = s.cfg.EncryptKey
	}
	localCompress := s.cfg.LocalCompress || s.cfg.Compress
	lOpts := transport.Options{
		TLSSingle:  s.cfg.LocalTLSSingle,
		HTTP2Proxy: !s.cfg.Redir && !s.cfg.DisableHTTP,
		WSCipher:   s.cfg.LocalWS,
		TCPSCipher: s.cfg.LocalTCPS,
		Type:       s.cfg.LocalType,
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
		return err
	}
	customSSUDP := strings.TrimSpace(s.cfg.SSUDPAddr) != ""
	for _, addr := range s.cfg.LocalAddrs {
		ln, err := lner.Listen(ctx, addr)
		if err != nil {
			return fmt.Errorf("sps listen %s: %w", addr, err)
		}
		s.lners = append(s.lners, ln)
		if !customSSUDP && s.cfg.SSUDPEnabled && s.cfg.SSMethod != "" && s.cfg.SSKey != "" && !s.cfg.DisableSS {
			if err := s.listenSSUDP(ctx, ln.Addr().String()); err != nil {
				return err
			}
		}
	}
	if customSSUDP && s.cfg.SSUDPEnabled && s.cfg.SSMethod != "" && s.cfg.SSKey != "" && !s.cfg.DisableSS {
		ssUDPAddrs, err := utils.ExpandAddrSpecs([]string{s.cfg.SSUDPAddr})
		if err != nil {
			return fmt.Errorf("sps ssudp-addr %q: %w", s.cfg.SSUDPAddr, err)
		}
		for _, addr := range ssUDPAddrs {
			if err := s.listenSSUDP(ctx, addr); err != nil {
				return err
			}
		}
	}
	s.control.Start(ctx)
	if s.fixedUDP != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			if err := s.fixedUDP.Serve(ctx); err != nil && ctx.Err() == nil {
				utils.Warn("sps SOCKS5 UDP relay: %v", err)
			}
		}()
	}
	for _, pc := range s.ssListeners {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.serveSSUDP(ctx, pc)
		}()
	}
	for _, ln := range s.lners {
		utils.Info("sps listening on %s", ln.Addr())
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
	if s.fixedUDP != nil {
		_ = s.fixedUDP.Close()
	}
	for _, pc := range s.ssListeners {
		_ = pc.Close()
	}
	s.kcpSessions.Close()
	s.workers.Wait()
	if s.udpAssocCache != nil {
		_ = s.udpAssocCache.Close()
	}
	utils.FlushGlobalTraffic(s.cfg.TrafficURL, s.cfg.AuthProxy)
	s.control.Wait()
	s.balancer.Close()
	if s.geoIPReader != nil {
		_ = s.geoIPReader.Close()
	}
	_ = auth.Close(s.authn)
}

func (s *Service) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var netErr net.Error
			utils.Warn("sps accept: %v", err)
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
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.dispatch(ctx, conn)
		}()
	}
}

// dispatch detects the incoming protocol and routes accordingly.
func (s *Service) dispatch(ctx context.Context, conn net.Conn) {
	ctx = transport.InboundContext(ctx, conn)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(s.handshakeTimeout())); err != nil {
		return
	}
	if s.cfg.Redir {
		s.handleRedir(ctx, conn)
		return
	}
	if stream, ok := conn.(*transport.HTTP2ProxyConn); ok {
		s.serveHTTPRequest(ctx, conn, conn, stream.Request)
		return
	}

	ssEnabled := s.cfg.SSMethod != "" && s.cfg.SSKey != "" && !s.cfg.DisableSS
	if ssEnabled && s.cfg.DisableHTTP && s.cfg.DisableSocks {
		s.handleSS(ctx, conn)
		return
	}
	probe, err := readProtocolProbe(conn, ssEnabled)
	if err != nil {
		return
	}
	var pc net.Conn = &peekConn{Conn: conn, peeked: probe}
	if !s.cfg.DisableHTTP && probe[0] == 0x16 {
		br := bufio.NewReaderSize(pc, utils.MaxPeekClientHello)
		host, tlsHello, err := utils.PeekTLSClientHello(br)
		if err != nil {
			return
		}
		pc = &utils.ReaderConn{Conn: conn, Reader: br}
		if tlsHello {
			if host != "" {
				s.forwardTransparent(ctx, pc, net.JoinHostPort(host, "443"), host)
			}
			return
		}
	}

	switch {
	case !s.cfg.DisableSocks && ((ssEnabled && looksLikeSOCKS5Probe(probe)) || (!ssEnabled && probe[0] == 0x05)):
		s.handleSOCKS5(ctx, pc)
	case !s.cfg.DisableHTTP && ((ssEnabled && looksLikeHTTPProbe(probe)) || (!ssEnabled && probe[0] >= 'A' && probe[0] <= 'Z')):
		s.handleHTTP(ctx, pc)
	case ssEnabled:
		s.handleSS(ctx, pc)
	default:
		utils.Warn("sps: unknown protocol byte 0x%02x", probe[0])
	}
}

type probeDecision uint8

const maxSOCKSProbeMethods = 255

const (
	probeNeedMore probeDecision = iota
	probeHTTP
	probeSOCKS
	probeOther
)

func readProtocolProbe(conn net.Conn, distinguishSS bool) ([]byte, error) {
	if !distinguishSS {
		var first [1]byte
		if _, err := io.ReadFull(conn, first[:]); err != nil {
			return nil, err
		}
		return first[:], nil
	}
	probe := make([]byte, 0, 258)
	var one [1]byte
	for len(probe) < cap(probe) {
		if _, err := io.ReadFull(conn, one[:]); err != nil {
			return nil, err
		}
		probe = append(probe, one[0])
		if classifyProtocolProbe(probe) != probeNeedMore {
			return probe, nil
		}
	}
	return probe, nil
}

func classifyProtocolProbe(probe []byte) probeDecision {
	if len(probe) == 0 {
		return probeNeedMore
	}
	if probe[0] == 0x05 {
		if len(probe) < 2 {
			return probeNeedMore
		}
		if probe[1] == 0 || probe[1] > maxSOCKSProbeMethods {
			return probeOther
		}
		need := 2 + int(probe[1])
		if len(probe) < need {
			return probeNeedMore
		}
		if looksLikeSOCKS5Probe(probe) {
			return probeSOCKS
		}
		return probeOther
	}
	return classifyHTTPProbe(probe)
}

func classifyHTTPProbe(probe []byte) probeDecision {
	for _, method := range [...]string{"CONNECT ", "DELETE ", "GET ", "HEAD ", "OPTIONS ", "PATCH ", "POST ", "PUT ", "TRACE "} {
		if bytes.HasPrefix(probe, []byte(method)) {
			return probeHTTP
		}
		if bytes.HasPrefix([]byte(method), probe) {
			return probeNeedMore
		}
	}
	return probeOther
}

func looksLikeHTTPProbe(probe []byte) bool {
	return classifyHTTPProbe(probe) == probeHTTP
}

func looksLikeSOCKS5Probe(probe []byte) bool {
	if len(probe) < 3 || probe[0] != 0x05 {
		return false
	}
	nmethods := int(probe[1])
	return nmethods > 0 && len(probe) >= 2+nmethods
}

func (s *Service) handleHTTP(ctx context.Context, conn net.Conn) {
	if s.cfg.HTTPHeaderTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(s.cfg.HTTPHeaderTimeout)); err != nil {
			return
		}
	}
	br, err := utils.BufferedProxyRequestSize(conn, utils.ProxyHeaderLimit, s.cfg.HTTPHeaderBuffer)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if s.cfg.HTTPHeaderTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(s.handshakeTimeout())); err != nil {
			return
		}
	}
	if req.Method == http.MethodConnect && (req.ContentLength > 0 || len(req.TransferEncoding) != 0) {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	s.serveHTTPRequest(ctx, conn, &utils.ReaderConn{Conn: conn, Reader: br}, req)
}

func (s *Service) serveHTTPRequest(ctx context.Context, conn, relayConn net.Conn, req *http.Request) {
	host, err := utils.HTTPProxyTarget(req)
	if err != nil {
		_ = utils.WriteProxyStatus(conn, http.StatusBadRequest)
		return
	}
	fields := req.Header.Values("Proxy-Authorization")
	clientUser, pass, valid := auth.CheckProxyBasicAuth(fields, s.localCredentialAuth && !s.cfg.AuthNoUser, s.cfg.AuthURL != "")
	if !valid && s.localCredentialAuth {
		_ = utils.WriteProxyStatus(conn, http.StatusProxyAuthRequired)
		return
	}
	client := proxyCredentials{user: clientUser, pass: pass, present: valid && len(fields) != 0, malformed: !valid}
	policy, release, ok := s.authenticateHTTP(ctx, conn, utils.HTTPAuthTarget(req, host), client)
	if !ok {
		return
	}
	defer release()
	user := client.user
	ctx, unregisterControl := s.control.RegisterContext(ctx, conn, user)
	defer unregisterControl()
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")

	if !s.access.Allow(host) {
		_ = utils.WriteProxyStatus(conn, http.StatusForbidden)
		return
	}
	if !policy.AcquireServiceConn(user, s.connLimit) {
		return
	}
	defer s.connLimit.Release()
	target := s.rewriter.Rewrite(host)
	// WriteProxy addresses the original authority. A different dial target
	// needs a tunnel so the origin can still receive the original Host.
	forwardHTTP := target == host && utils.CanForwardHTTPProxyRequest(req)

	acknowledged := false
	var beforeAliasFallback func() error
	if probe, ok := conn.(*peekConn); ok && req.ProtoMajor == 1 && req.Method == http.MethodConnect && target == host {
		if _, plainTCP := probe.Conn.(*net.TCPConn); plainTCP {
			beforeAliasFallback = func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := conn.SetWriteDeadline(time.Now().Add(s.handshakeTimeout())); err != nil {
					return err
				}
				// v15.2 acknowledges the alias before the system DNS fallback.
				// Never append another status after even a partial reply.
				acknowledged = true
				return utils.WriteProxyStatus(conn, http.StatusOK)
			}
		}
	}
	upstream, err := s.dialRequest(ctx, conn, target, policy, client, nil, forwardHTTP, beforeAliasFallback)
	if err != nil {
		if acknowledged {
			utils.Warn("sps connect %s: %v", target, err)
			return
		}
		status := http.StatusBadGateway
		if errors.Is(err, errMalformedClientAuth) {
			status = http.StatusProxyAuthRequired
		} else if beforeAliasFallback != nil && ctx.Err() == nil && errors.Is(err, utils.ErrUnresolvedDNSAlias) {
			status = http.StatusOK
		}
		_ = utils.WriteProxyStatus(conn, status)
		return
	}
	defer upstream.Close()
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(user, conn.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}
	if req.Method == http.MethodConnect && !acknowledged {
		if err := utils.WriteProxyStatus(conn, http.StatusOK); err != nil {
			return
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	totalLimiter, releaseTotal := s.acquireTotalLimiter(user, conn.RemoteAddr().String(), conn.LocalAddr().String(), policy)
	defer releaseTotal()
	sniffDomain := ""
	if s.cfg.SniffDomain {
		if req.Method == http.MethodConnect {
			relayConn, sniffDomain = s.sniffConn(relayConn)
		} else {
			sniffDomain = strings.TrimSuffix(req.Host, ":80")
		}
	}
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "sps",
		Username:      user,
		ClientAddr:    conn.RemoteAddr().String(),
		ServerAddr:    conn.LocalAddr().String(),
		TargetAddr:    target,
		OutLocalAddr:  utils.ConnAddr(upstream, true),
		OutRemoteAddr: utils.ConnAddr(upstream, false),
		Upstream:      utils.ConnUpstream(upstream),
		SniffDomain:   sniffDomain,
		SniffEnabled:  s.cfg.SniffDomain,
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	if req.Method != http.MethodConnect {
		if err := utils.ForwardHTTPRequest(ctx, relayConn, upstream, req, s.effectiveRateLimit(policy), totalLimiter, traffic, s.cfg.Timeout); err != nil {
			utils.Debug("sps HTTP forward %s: %v", target, err)
		}
		return
	}
	up, down := utils.RelayContext(ctx, relayConn, upstream, s.effectiveRateLimit(policy), totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) handleSOCKS5(ctx context.Context, conn net.Conn) {
	// Re-read SOCKS5 greeting from the peeked connection.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	var policy auth.Result
	var user string
	var pass string
	srcIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	requireAuth := s.authn != nil && !s.cfg.AuthNoUser
	offeredAuth := hasSocksMethod(methods, 0x02)
	offeredNoAuth := hasSocksMethod(methods, 0x00)
	preferUserPass := s.localCredentialAuth || s.mayCascadeUserPass
	acceptUserPass := s.authn != nil || s.parentTakesUserPass
	var client proxyCredentials
	switch {
	case offeredAuth && (requireAuth || preferUserPass || !offeredNoAuth && acceptUserPass):
		if err := utils.WriteFull(conn, []byte{0x05, 0x02}); err != nil {
			return
		}
		var result auth.Result
		var ok bool
		user, pass, result, ok = s.doUserPassAuth(ctx, conn)
		if !ok {
			return
		}
		policy = result
		client = proxyCredentials{user: user, pass: pass, present: true}
	case offeredNoAuth && !requireAuth:
		if s.authn != nil && s.cfg.AuthNoUser {
			result, err := s.authenticateSOCKS(conn, auth.Request{Context: ctx})
			if err != nil || !result.OK {
				_ = utils.WriteFull(conn, []byte{0x05, 0xff})
				return
			}
			policy = result
		}
	default:
		_ = utils.WriteFull(conn, []byte{0x05, 0xff})
		return
	}
	quota, ok := auth.AcquireConnQuota(user, srcIP, policy.TCPQuota(user), s.userLimit, s.ipLimit, s.keyRate)
	if !ok {
		if !client.present {
			_ = utils.WriteFull(conn, []byte{0x05, 0xff})
		}
		return
	}
	defer quota.Release()
	if !client.present {
		if err := utils.WriteFull(conn, []byte{0x05, 0x00}); err != nil {
			return
		}
	}
	ctx, unregisterControl := s.control.RegisterContext(ctx, conn, user)
	defer unregisterControl()

	// Request
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil {
		return
	}
	if reqHdr[0] != 0x05 || reqHdr[2] != 0x00 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]
	host, err := readSocksAddr(conn, atyp)
	if err != nil {
		_ = writeSocksReply(conn, 0x08, nil)
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if cmd == 0x03 {
		if !s.cfg.UDPEnabled {
			_ = utils.WriteFull(conn, []byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		udpPolicy, ok := s.authenticateUDPAssociate(ctx, conn, user, pass, policy, quota)
		if !ok {
			_ = writeSocksReply(conn, 0x02, nil)
			return
		}
		if !udpPolicy.AcquireServiceConn(user, s.connLimit) {
			return
		}
		defer s.connLimit.Release()
		s.handleSocksUDPAssoc(ctx, conn, target, udpPolicy, client)
		return
	}
	if cmd != 0x01 {
		_ = utils.WriteFull(conn, []byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if port == 0 {
		_ = writeSocksReply(conn, 0x04, nil)
		return
	}
	if !s.access.Allow(target) {
		_ = utils.WriteFull(conn, []byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if !policy.AcquireServiceConn(user, s.connLimit) {
		return
	}
	defer s.connLimit.Release()
	target = s.rewriter.Rewrite(target)

	var bound net.Addr
	upstream, err := s.dialRequest(ctx, conn, target, policy, client, &bound, false, nil)
	if err != nil {
		_ = utils.WriteFull(conn, []byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(user, conn.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}
	if bound == nil {
		bound = upstream.LocalAddr()
	}
	if err := writeSocksReply(conn, 0x00, bound); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relayConn, sniffDomain := s.sniffConn(conn)
	totalLimiter, releaseTotal := s.acquireTotalLimiter(user, conn.RemoteAddr().String(), conn.LocalAddr().String(), policy)
	defer releaseTotal()
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "sps",
		Username:      user,
		ClientAddr:    conn.RemoteAddr().String(),
		ServerAddr:    conn.LocalAddr().String(),
		TargetAddr:    target,
		OutLocalAddr:  utils.ConnAddr(upstream, true),
		OutRemoteAddr: utils.ConnAddr(upstream, false),
		Upstream:      utils.ConnUpstream(upstream),
		SniffDomain:   sniffDomain,
		SniffEnabled:  s.cfg.SniffDomain,
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	up, down := utils.RelayContext(ctx, relayConn, upstream, s.effectiveRateLimit(policy), totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) udpTraffic(user string) socksudp.Traffic {
	return socksudp.Traffic{URL: s.cfg.TrafficURL, ProxyURL: s.cfg.AuthProxy, Service: "sps", Username: user,
		Mode: s.cfg.TrafficMode, Interval: s.cfg.TrafficInterval, FastGlobal: s.cfg.FastGlobal, SniffEnabled: s.cfg.SniffDomain}
}

func (s *Service) udpForwarder(clientAddr, listenerAddr string, policy auth.Result, client proxyCredentials) (socksudp.ExchangeFunc, func()) {
	total, release := s.acquireTotalLimiter(client.user, clientAddr, listenerAddr, policy)
	forward := socksudp.ExchangeFunc(func(ctx context.Context, target string, payload []byte) (string, []byte, error) {
		return s.exchangeUDPPacket(ctx, target, payload, clientAddr, listenerAddr, policy, client)
	})
	return forward.WithTotalRate(total), release
}

func (s *Service) handleSocksUDPAssoc(ctx context.Context, conn net.Conn, expectedUDPAddr string, policy auth.Result, client proxyCredentials) {
	relay := s.fixedUDP
	if relay == nil {
		var err error
		relay, err = socksudp.ListenForControl(conn.LocalAddr(), s.cfg.UDPCompat)
		if err != nil {
			_ = utils.WriteFull(conn, []byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := relay.Serve(ctx); err != nil && ctx.Err() == nil {
				utils.Warn("sps SOCKS5 UDP relay: %v", err)
			}
		}()
		defer func() {
			_ = relay.Close()
			<-done
		}()
	}
	forward, releaseTotal := s.udpForwarder(conn.RemoteAddr().String(), conn.LocalAddr().String(), policy, client)
	defer releaseTotal()
	id, endpoint := relay.Associate(conn, expectedUDPAddr, func(exchangeCtx context.Context, target string, payload []byte) (string, []byte, error) {
		if !s.access.Allow(target) {
			return "", nil, fmt.Errorf("UDP target not allowed")
		}
		target = s.rewriter.Rewrite(target)
		return forward(exchangeCtx, target, payload)
	}, s.udpTraffic(client.user))
	if id == 0 {
		_ = writeSocksReply(conn, 0x01, nil)
		return
	}
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(client.user, conn.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}
	defer relay.Unregister(id)
	if err := writeSocksReply(conn, 0x00, endpoint); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relay.WaitControl(ctx, conn, id, s.cfg.UDPIdle)
}

var udpDirectBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

func listenFixedUDP(localAddrs []string, port int, compat bool) (*socksudp.Relay, error) {
	var concreteV6 string
	allSameConcreteV6 := len(localAddrs) > 0
	for _, addr := range localAddrs {
		host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil {
			allSameConcreteV6 = false
			break
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Is4In6() || ip.IsUnspecified() {
			allSameConcreteV6 = false
			break
		}
		canonical := ip.String()
		if concreteV6 == "" {
			concreteV6 = canonical
		} else if concreteV6 != canonical {
			allSameConcreteV6 = false
			break
		}
	}
	if allSameConcreteV6 {
		return socksudp.Listen(net.JoinHostPort(concreteV6, strconv.Itoa(port)), compat)
	}
	relay, err := socksudp.Listen(fmt.Sprintf(":%d", port), compat)
	if err != nil {
		relay, err = socksudp.Listen(fmt.Sprintf("0.0.0.0:%d", port), compat)
	}
	return relay, err
}

func (s *Service) exchangeUDPPacket(ctx context.Context, target string, payload []byte, clientAddr, listenerAddr string, policy auth.Result, client proxyCredentials) (string, []byte, error) {
	endpoint, useParent, release, err := s.selectUDPParent(ctx, target, clientAddr, policy, client)
	if err != nil {
		return "", nil, err
	}
	defer release()
	if useParent {
		return s.exchangeUDPViaSocksParent(ctx, endpoint, target, payload, clientAddr, listenerAddr)
	}
	return s.exchangeUDPDirect(ctx, target, payload, listenerAddr, policy)
}

func (s *Service) exchangeUDPDirect(ctx context.Context, target string, payload []byte, listenerAddr string, policy auth.Result) (string, []byte, error) {
	source, err := s.effectiveLocalIP(listenerAddr, cmp.Or(s.cfg.Jumper, target), policy)
	if err != nil {
		return "", nil, err
	}
	out, err := s.udpRoute.Dial(ctx, target, source, s.udpTimeout())
	if err != nil {
		return "", nil, err
	}
	defer out.Close()
	stop := context.AfterFunc(ctx, func() { _ = out.Close() })
	defer stop()
	if err := out.SetDeadline(time.Now().Add(s.udpTimeout())); err != nil {
		return "", nil, err
	}
	socksudp.TrackOutbound(ctx, out, "")
	if err := writeUDPDatagram(out, payload); err != nil {
		return "", nil, err
	}
	socksudp.CountUpload(ctx, len(payload))
	bufPtr := udpDirectBufPool.Get().(*[]byte)
	defer udpDirectBufPool.Put(bufPtr)
	resp := *bufPtr
	n, err := out.Read(resp)
	if err != nil {
		return "", nil, err
	}
	return target, append([]byte(nil), resp[:n]...), nil
}

func (s *Service) exchangeUDPViaSocksParent(ctx context.Context, endpoint parentEndpoint, target string, payload []byte, clientAddr, listenerAddr string) (string, []byte, error) {
	source, err := s.effectiveLocalIP(listenerAddr, cmp.Or(s.cfg.Jumper, endpoint.Addr), auth.Result{})
	if err != nil {
		return "", nil, err
	}
	parent, _, _ := strings.Cut(endpoint.Addr, "/")
	upstream := "socks5://" + parent
	if s.udpAssocCache == nil {
		assoc, err := s.openSocksUDPAssociation(ctx, endpoint, source)
		if err != nil {
			return "", nil, err
		}
		defer assoc.Close()
		return assoc.Exchange(ctx, target, payload, s.udpTimeout(), upstream)
	}
	key := socksudp.FormatAssociationCacheKey(endpoint.UpstreamEndpoint, s.cfg.ParentType, endpoint.user, endpoint.pass, source, s.cfg.UDPKeyRule, clientAddr, listenerAddr)
	assoc := s.udpAssocCache.Acquire(key)
	fromCache := assoc != nil
	if assoc == nil {
		assoc, err = s.openSocksUDPAssociation(ctx, endpoint, source)
		if err != nil {
			return "", nil, err
		}
	}
	from, reply, reusable, err := assoc.ExchangeCached(ctx, target, payload, s.udpTimeout(), upstream, nil)
	if reusable {
		s.udpAssocCache.Release(key, assoc)
		return from, reply, nil
	}
	_ = assoc.Close()
	if err != nil && fromCache && errors.Is(err, socksudp.ErrStaleAssociation) && ctx.Err() == nil {
		assoc, err = s.openSocksUDPAssociation(ctx, endpoint, source)
		if err != nil {
			return "", nil, err
		}
		from, reply, reusable, err = assoc.ExchangeCached(ctx, target, payload, s.udpTimeout(), upstream, nil)
		if reusable {
			s.udpAssocCache.Release(key, assoc)
			return from, reply, nil
		}
		_ = assoc.Close()
	}
	return from, reply, err
}

func (s *Service) selectUDPParent(ctx context.Context, target, clientAddr string, policy auth.Result, client proxyCredentials) (parentEndpoint, bool, func(), error) {
	release := func() {}
	if policy.Upstream == "" && (s.balancer == nil || s.geoForceDirect(ctx, target, policy)) {
		return parentEndpoint{}, false, release, nil
	}
	upAddr, up, err := s.balancer.SelectParent(policy.Upstream, clientAddr, target)
	if err != nil {
		return parentEndpoint{}, false, release, err
	}
	endpoint, err := s.selectedParent(upAddr, up != nil, client)
	if err != nil {
		return parentEndpoint{}, false, release, err
	}
	if endpoint.Proto != "socks" {
		return parentEndpoint{}, false, release, fmt.Errorf("udp parent requires socks upstream, got %s", endpoint.Proto)
	}
	if up != nil {
		up.AddConn(1)
		release = func() { up.AddConn(-1) }
	}
	return endpoint, true, release, nil
}

func (s *Service) parentTransport() transport.Options {
	return transport.Options{
		Type: s.cfg.ParentType, WSCipher: s.cfg.ParentWS,
		TCPSCipher: s.cfg.ParentTCPS,
		CertFile:   s.cfg.CertFile, KeyFile: s.cfg.KeyFile, CertBytes: s.cfg.CertBytes, KeyBytes: s.cfg.KeyBytes, CABytes: s.cfg.CABytes,
		TLSSingle: s.cfg.ParentTLSSingle, EncryptKey: s.cfg.ParentEncryptKey, Compress: s.cfg.ParentCompress,
		KCPKey: s.cfg.KCPKey, KCPConfig: s.cfg.KCPConfig, KCPSessions: &s.kcpSessions,
		SSHKnownHosts: s.cfg.SSHKnownHosts, SSHHostKeySHA256: s.cfg.SSHHostKeySHA256,
		Timeout: s.cfg.Timeout, Jumper: s.cfg.Jumper, Resolver: s.resolver,
	}
}

func (s *Service) openSocksUDPAssociation(ctx context.Context, endpoint parentEndpoint, source string) (*socksudp.Association, error) {
	opts := s.parentTransport().WithUpstream(endpoint.UpstreamEndpoint)
	opts.LocalIP = source
	dialer, err := transport.NewDialer(opts)
	if err != nil {
		return nil, err
	}
	conn, err := dialer.Dial(ctx, endpoint.DialAddress(opts.Type))
	if err != nil {
		return nil, err
	}
	parent, _, _ := strings.Cut(endpoint.Addr, "/")
	return s.udpRoute.Associate(ctx, conn, parent, endpoint.user, endpoint.pass, source, normalizeTimeout(opts.Timeout))
}

func (s *Service) udpTimeout() time.Duration {
	if s.cfg.Timeout > 0 {
		return s.cfg.Timeout
	}
	return 10 * time.Second
}

func (s *Service) handshakeTimeout() time.Duration {
	return normalizeTimeout(s.cfg.Timeout)
}

func normalizeTimeout(timeout time.Duration) time.Duration {
	if timeout > 0 {
		return timeout
	}
	return 10 * time.Second
}

func splitSocksUDPPacket(data []byte) (string, []byte, error) {
	return socksudp.SplitDatagram(data)
}

func buildSocksUDPHeaderTarget(target string) ([]byte, error) {
	return socksudp.BuildHeader(target)
}

func (s *Service) handleSS(ctx context.Context, conn net.Conn) {
	spec, err := ss.NewCipherSpec(s.cfg.SSMethod, s.cfg.SSKey)
	if err != nil {
		utils.Warn("sps ss cipher: %v", err)
		return
	}
	ssConn, err := ss.WrapServerConn(conn, spec)
	if err != nil {
		return
	}
	target, err := ss.ReadAddr(ssConn)
	if err != nil {
		utils.Warn("sps ss read target: %v", err)
		return
	}
	if !s.access.Allow(target) {
		return
	}
	target = s.rewriter.Rewrite(target)
	policy, releasePolicy, ok := s.authenticateOpaque(ctx, conn.RemoteAddr().String(), conn.LocalAddr().String(), "", "socks")
	if !ok {
		return
	}
	defer releasePolicy()
	if !policy.AcquireServiceConn("", s.connLimit) {
		return
	}
	defer s.connLimit.Release()
	ctx, unregisterControl := s.control.RegisterContext(ctx, conn, "")
	defer unregisterControl()
	upstream, err := s.dialRequest(ctx, conn, target, policy, proxyCredentials{}, nil, false, nil)
	if err != nil {
		utils.Warn("sps ss dial %s: %v", target, err)
		return
	}
	defer upstream.Close()
	if s.authn != nil {
		release := auth.TrackEstablishedTCP("", conn.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relayConn, sniffDomain := s.sniffConn(ssConn)
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "sps",
		ClientAddr:    conn.RemoteAddr().String(),
		ServerAddr:    conn.LocalAddr().String(),
		TargetAddr:    target,
		OutLocalAddr:  utils.ConnAddr(upstream, true),
		OutRemoteAddr: utils.ConnAddr(upstream, false),
		Upstream:      utils.ConnUpstream(upstream),
		SniffDomain:   sniffDomain,
		SniffEnabled:  s.cfg.SniffDomain,
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	totalLimiter, releaseTotal := s.acquireTotalLimiter("", conn.RemoteAddr().String(), conn.LocalAddr().String(), policy)
	defer releaseTotal()
	up, down := utils.RelayContext(ctx, relayConn, upstream, s.effectiveRateLimit(policy), totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) handleRedir(ctx context.Context, conn net.Conn) {
	target, err := transparent.OriginalDst(conn)
	if err != nil {
		utils.Warn("sps redir original dst: %v", err)
		return
	}
	s.forwardTransparent(ctx, conn, target, "")
}

func (s *Service) forwardTransparent(ctx context.Context, conn net.Conn, target, serverName string) {
	if target == conn.LocalAddr().String() || !s.access.Allow(target) {
		return
	}
	destination := s.rewriter.Rewrite(target)
	if destination == conn.LocalAddr().String() {
		utils.Warn("sps transparent destination is the listener itself")
		return
	}
	policy, releasePolicy, ok := s.authenticateOpaque(ctx, conn.RemoteAddr().String(), conn.LocalAddr().String(), target, "http")
	if !ok {
		return
	}
	defer releasePolicy()
	if !policy.AcquireServiceConn("", s.connLimit) {
		return
	}
	defer s.connLimit.Release()
	ctx, unregisterControl := s.control.RegisterContext(ctx, conn, "")
	defer unregisterControl()
	upstream, err := s.dialRequest(ctx, conn, destination, policy, proxyCredentials{}, nil, false, nil)
	if err != nil {
		utils.Warn("sps transparent dial %s: %v", destination, err)
		return
	}
	defer upstream.Close()
	if s.authn != nil {
		release := auth.TrackEstablishedTCP("", conn.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relayConn, sniffDomain := conn, ""
	if s.cfg.SniffDomain {
		if serverName != "" {
			sniffDomain = serverName
		} else {
			relayConn, sniffDomain = s.sniffConn(conn)
		}
	}
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "sps",
		ClientAddr:    conn.RemoteAddr().String(),
		ServerAddr:    conn.LocalAddr().String(),
		TargetAddr:    destination,
		OutLocalAddr:  utils.ConnAddr(upstream, true),
		OutRemoteAddr: utils.ConnAddr(upstream, false),
		Upstream:      utils.ConnUpstream(upstream),
		SniffDomain:   sniffDomain,
		SniffEnabled:  s.cfg.SniffDomain,
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	totalLimiter, releaseTotal := s.acquireTotalLimiter("", conn.RemoteAddr().String(), conn.LocalAddr().String(), policy)
	defer releaseTotal()
	up, down := utils.RelayContext(ctx, relayConn, upstream, s.effectiveRateLimit(policy), totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) sniffConn(conn net.Conn) (net.Conn, string) {
	if !s.cfg.SniffDomain {
		return conn, ""
	}
	const maxSniff = 64 << 10
	deadline := time.Now().Add(250 * time.Millisecond)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return conn, ""
	}
	prefix := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for len(prefix) < maxSniff {
		n, err := conn.Read(buf[:min(len(buf), maxSniff-len(prefix))])
		if n > 0 {
			prefix = append(prefix, buf[:n]...)
			if domain := utils.SniffDomain(prefix); domain != "" {
				_ = conn.SetReadDeadline(time.Time{})
				return &peekConn{Conn: conn, peeked: prefix}, domain
			}
			if prefix[0] == 0x16 {
				if _, complete := utils.SniffTLSClientHello(prefix); complete {
					break
				}
			} else if bytes.Contains(prefix, []byte("\r\n\r\n")) || classifyHTTPProbe(prefix) == probeOther {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	if len(prefix) == 0 {
		return conn, ""
	}
	return &peekConn{Conn: conn, peeked: prefix}, utils.SniffDomain(prefix)
}

// Filter the network source before handing the packet to the cipher.
type ssUDPSourceConn struct {
	net.PacketConn
	sources *filter.IPFilter
}

func (c *ssUDPSourceConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, peer, err := c.PacketConn.ReadFrom(p)
		if err != nil || c.sources.Allow(peer.String()) {
			return n, peer, err
		}
	}
}

func (s *Service) listenSSUDP(ctx context.Context, addr string) error {
	listener, err := utils.ListenUDPPackets(ctx, addr, s.cfg.BindListen || len(s.cfg.BindIPs) != 0)
	if err != nil {
		return fmt.Errorf("sps ss udp listen %s: %w", addr, err)
	}
	spec, err := ss.NewCipherSpec(s.cfg.SSMethod, s.cfg.SSKey)
	if err != nil {
		listener.Close()
		return err
	}
	var pc net.PacketConn = listener
	if s.cfg.IPAllowFile != "" || s.cfg.IPDenyFile != "" {
		pc = &ssUDPSourceConn{PacketConn: pc, sources: s.ipFilt}
	}
	spc, err := ss.WrapPacketConn(pc, spec)
	if err != nil {
		pc.Close()
		return err
	}
	utils.Info("sps ss udp listening on %s", spc.LocalAddr())
	s.ssListeners = append(s.ssListeners, spc)
	return nil
}

func (s *Service) serveSSUDP(ctx context.Context, pc net.PacketConn) {
	defer pc.Close()
	buf := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if err := pc.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return
		}
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if clientAddr != nil {
				// The cipher rejected this packet. The socket can receive the next one.
				continue
			}
			utils.Warn("sps SS UDP read: %v", err)
			return
		}
		path, ok := clientAddr.(utils.UDPPacketAddr)
		if !ok {
			utils.Warn("sps SS UDP: missing datagram return address")
			return
		}
		release, ok := s.ssUDPSlots.TryAcquire("", path)
		if !ok {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			defer release()
			s.handleSSUDPPacket(ctx, pc, path, pkt)
		}()
	}
}

func (s *Service) handleSSUDPPacket(ctx context.Context, pc net.PacketConn, clientAddr utils.UDPPacketAddr, pkt []byte) {
	if ctx.Err() != nil {
		return
	}
	target, payload, err := ss.SplitPacket(pkt)
	if err != nil || !s.access.Allow(target) {
		return
	}
	localAddr := clientAddr.LocalAddr()
	ctx, finish := s.udpTraffic("").Begin(ctx, clientAddr, localAddr, target)
	delivered := 0
	defer func() { finish(delivered) }()
	target = s.rewriter.Rewrite(target)
	policy, releasePolicy, ok := s.authenticateOpaqueRequest(auth.Request{
		Context: ctx, ClientAddr: clientAddr.String(), LocalAddr: localAddr.String(), Service: "socks",
	}, true)
	if !ok {
		return
	}
	defer releasePolicy()
	forward, releaseTotal := s.udpForwarder(clientAddr.String(), localAddr.String(), policy, proxyCredentials{})
	defer releaseTotal()
	respTarget, resp, err := forward(ctx, target, payload)
	if err != nil {
		return
	}
	plain, err := ss.PacketWithAddr(respTarget, resp)
	if err != nil {
		return
	}
	if ctx.Err() != nil {
		return
	}
	if n, err := pc.WriteTo(plain, clientAddr); err == nil && n == len(plain) {
		delivered = len(resp)
	}
}

func (s *Service) authenticateOpaque(ctx context.Context, clientAddr, localAddr, target, service string) (auth.Result, func(), bool) {
	return s.authenticateOpaqueRequest(auth.Request{
		Context: ctx, ClientAddr: clientAddr, LocalAddr: localAddr, Target: target, Service: service,
	}, false)
}

func (s *Service) authenticateOpaqueRequest(req auth.Request, datagram bool) (auth.Result, func(), bool) {
	if s.authn == nil {
		return auth.Result{}, func() {}, true
	}
	if !s.cfg.AuthNoUser {
		return auth.Result{}, func() {}, false
	}
	req.SrcIP, _, _ = net.SplitHostPort(req.ClientAddr)
	req.SPS = true
	result, err := auth.AuthenticateRequest(s.authn, req)
	if err != nil || !result.OK {
		return auth.Result{}, func() {}, false
	}
	limits := result
	if !datagram {
		limits = result.TCPQuota("")
	}
	quota, ok := auth.AcquireConnQuota("", req.SrcIP, limits, s.userLimit, s.ipLimit, s.keyRate)
	if !ok {
		return auth.Result{}, func() {}, false
	}
	return result, quota.Release, true
}

func (s *Service) authenticateHTTP(ctx context.Context, conn net.Conn, target string, client proxyCredentials) (auth.Result, func(), bool) {
	if s.authn == nil {
		return auth.Result{}, func() {}, true
	}
	user := client.user
	result, err := auth.AuthenticateConn(s.authn, conn, auth.Request{
		Context: ctx, User: user, Pass: client.pass, Target: target, Service: "http", SPS: true,
	}, s.cfg.AuthURL != "", s.handshakeTimeout())
	if err != nil || !result.OK {
		_ = utils.WriteProxyStatus(conn, http.StatusProxyAuthRequired)
		return auth.Result{}, func() {}, false
	}
	srcIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	quota, acquired := auth.AcquireConnQuota(user, srcIP, result.TCPQuota(user), s.userLimit, s.ipLimit, s.keyRate)
	if !acquired {
		_ = utils.WriteProxyStatus(conn, http.StatusTooManyRequests)
		return auth.Result{}, func() {}, false
	}
	return result, quota.Release, true
}

func writeSocksReply(conn net.Conn, replyCode byte, bound net.Addr) error {
	return wire.WriteReply(conn, replyCode, bound)
}

func writeUDPDatagram(conn io.Writer, payload []byte) error {
	n, err := conn.Write(payload)
	if err != nil {
		return err
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}

func (s *Service) authenticateSOCKS(conn net.Conn, req auth.Request) (auth.Result, error) {
	req.SPS = true
	return auth.AuthenticateSOCKS(s.authn, conn, req, s.cfg.AuthURL != "", s.handshakeTimeout())
}

func (s *Service) doUserPassAuth(ctx context.Context, conn net.Conn) (string, string, auth.Result, bool) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", "", auth.Result{}, false
	}
	if hdr[0] != 0x01 || hdr[1] == 0 {
		_ = utils.WriteFull(conn, []byte{0x01, 0x01})
		return "", "", auth.Result{}, false
	}
	user := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, user); err != nil {
		return "", "", auth.Result{}, false
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(conn, plen); err != nil {
		return "", "", auth.Result{}, false
	}
	if plen[0] == 0 {
		_ = utils.WriteFull(conn, []byte{0x01, 0x01})
		return "", "", auth.Result{}, false
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(conn, pass); err != nil {
		return "", "", auth.Result{}, false
	}
	username, password := string(user), string(pass)
	result, err := s.authenticateSOCKS(conn, auth.Request{Context: ctx, User: username, Pass: password})
	if err != nil || !result.OK {
		_ = utils.WriteFull(conn, []byte{0x01, 0x01})
		return "", "", auth.Result{}, false
	}
	if err := utils.WriteFull(conn, []byte{0x01, 0x00}); err != nil {
		return "", "", auth.Result{}, false
	}
	return username, password, result, true
}

func (s *Service) authenticateUDPAssociate(ctx context.Context, conn net.Conn, user, pass string, base auth.Result, quota *auth.ConnQuota) (auth.Result, bool) {
	if s.authn == nil {
		return base, true
	}
	result, err := s.authenticateSOCKS(conn, auth.Request{Context: ctx, User: user, Pass: pass, UDPAssociate: true})
	if err != nil || !result.OK {
		quota.Release()
		return auth.Result{}, false
	}
	if !quota.ApplyUDP(result, base.UserQPS) {
		return auth.Result{}, false
	}
	return mergeAuthPolicy(base, result), true
}

func mergeAuthPolicy(base, override auth.Result) auth.Result {
	base.OK = base.OK || override.OK
	if override.UserConns > 0 {
		base.UserConns = override.UserConns
	}
	if override.IPConns > 0 {
		base.IPConns = override.IPConns
	}
	if override.UserRate > 0 {
		base.UserRate = override.UserRate
	}
	if override.IPRate > 0 {
		base.IPRate = override.IPRate
	}
	if override.UserTotalRate > 0 {
		base.UserTotalRate = override.UserTotalRate
	}
	if override.IPTotalRate > 0 {
		base.IPTotalRate = override.IPTotalRate
	}
	if override.PortTotalRate > 0 {
		base.PortTotalRate = override.PortTotalRate
	}
	if override.UserQPS > 0 {
		base.UserQPS = override.UserQPS
	}
	if override.IPQPS > 0 {
		base.IPQPS = override.IPQPS
	}
	if override.Upstream != "" {
		base.Upstream = override.Upstream
	}
	if override.Outgoing != "" {
		base.Outgoing = override.Outgoing
	}
	if override.RotationTime > 0 {
		base.RotationTime = override.RotationTime
	}
	return base
}

func (s *Service) effectiveRateLimit(policy auth.Result) int64 {
	if policy.UserRate > 0 {
		return policy.UserRate
	}
	if policy.IPRate > 0 {
		return policy.IPRate
	}
	return s.cfg.RateLimit
}

func (s *Service) acquireTotalLimiter(user, clientAddr, listenerAddr string, policy auth.Result) (*utils.ByteRateLimiter, func()) {
	srcIP, _, _ := net.SplitHostPort(clientAddr)
	_, port, _ := net.SplitHostPort(listenerAddr)
	switch {
	case policy.UserTotalRate > 0:
		return s.byteRate.Acquire("user:"+user, policy.UserTotalRate)
	case policy.IPTotalRate > 0 && srcIP != "":
		return s.byteRate.Acquire("ip:"+srcIP, policy.IPTotalRate)
	case policy.PortTotalRate > 0 && port != "":
		return s.byteRate.Acquire("port:"+port, policy.PortTotalRate)
	default:
		return nil, func() {}
	}
}

func (s *Service) effectiveLocalIP(listenerAddr, peerAddr string, policy auth.Result) (string, error) {
	if ip := policy.DirectOutgoing(); ip != "" {
		return ip, nil
	}
	selector := s.bindSelector
	if selector == nil {
		selector = utils.NewBindSelector(s.cfg.BindListen, s.cfg.BindIPs, s.cfg.BindRefresh)
	}
	return selector.SelectForPeer(listenerAddr, peerAddr)
}

func (s *Service) dialRequest(ctx context.Context, conn net.Conn, target string, policy auth.Result, client proxyCredentials, bound *net.Addr, forwardHTTP bool, beforeAliasFallback func() error) (net.Conn, error) {
	return utils.DialForProxyReply(conn, s.cfg.Timeout, func() (net.Conn, error) {
		return s.dialUpstream(ctx, target, conn.RemoteAddr().String(), conn.LocalAddr().String(), policy, client, bound, forwardHTTP, beforeAliasFallback)
	})
}

func (s *Service) geoForceDirect(ctx context.Context, target string, policy auth.Result) bool {
	if s.balancer == nil || policy.Upstream != "" {
		return false
	}
	hasGeoSite := s.geoSiteList != nil
	hasGeoCountry := s.cfg.GeoCountry != ""
	if !hasGeoSite && !hasGeoCountry {
		return false
	}
	if hasGeoSite && s.geoSiteList.Match(target) {
		return false
	}
	if hasGeoCountry && s.geoIPReader != nil {
		geoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cc, _ := s.geoIPReader.LookupCountryWithResolver(geoCtx, s.resolver, target)
		cancel()
		if strings.EqualFold(cc, s.cfg.GeoCountry) {
			return false
		}
	}
	return true
}

func (s *Service) dialUpstream(ctx context.Context, target, clientAddr, listenerAddr string, policy auth.Result, client proxyCredentials, bound *net.Addr, forwardHTTP bool, beforeAliasFallback func() error) (net.Conn, error) {
	if len(s.cfg.LocalBindIPs) != 0 && s.loopGuard.Matches(ctx, listenerAddr, target) {
		return nil, fmt.Errorf("refusing proxy loop to %s", target)
	}
	forceDirect := s.geoForceDirect(ctx, target, policy)

	if (s.balancer == nil && policy.Upstream == "") || forceDirect {
		source, err := s.effectiveLocalIP(listenerAddr, target, policy)
		if err != nil {
			return nil, err
		}
		return s.loopGuard.DialDirectTCPWithAliasCallback(ctx, s.resolver, listenerAddr, target, source, s.cfg.Timeout, beforeAliasFallback)
	}
	upAddr, up, err := s.balancer.SelectParent(policy.Upstream, clientAddr, target)
	if err != nil {
		return nil, err
	}
	endpoint, err := s.selectedParent(upAddr, up != nil, client)
	if err != nil {
		return nil, err
	}
	source, err := s.effectiveLocalIP(listenerAddr, cmp.Or(s.cfg.Jumper, endpoint.Addr), auth.Result{})
	if err != nil {
		return nil, err
	}
	if endpoint.Proto == "ss" {
		if endpoint.ssMethod == "" {
			endpoint.ssMethod = s.cfg.ParentSSMethod
		}
		if endpoint.ssKey == "" {
			endpoint.ssKey = s.cfg.ParentSSKey
		}
	}

	pOpts := s.parentTransport().WithUpstream(endpoint.UpstreamEndpoint)
	pOpts.LocalIP = source
	pOpts.HTTP2Proxy = endpoint.Proto == "http" || endpoint.Proto == "h2c" || endpoint.Proto == "h2"
	conn, err := up.Dial(ctx, pOpts, endpoint.DialAddress(pOpts.Type))
	if err != nil {
		return nil, err
	}
	conn = up.Track(conn)
	if err := conn.SetDeadline(time.Now().Add(normalizeTimeout(pOpts.Timeout))); err != nil {
		conn.Close()
		return nil, err
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if pOpts.UsesHTTP2Proxy() {
		connect := transport.H2CConnect
		if pOpts.Type == "h2" {
			connect = transport.H2Connect
		}
		h2conn, err := connect(conn, target, endpoint.user, endpoint.pass)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return utils.WithUpstream(h2conn, upAddr), nil
	}
	if forwardHTTP && endpoint.Proto == "http" && !endpoint.luminati {
		return utils.WithHTTPForwardProxyOptions(conn, upAddr, endpoint.basicAuthorization(), s.cfg.DisableProxyHost), nil
	}
	switch endpoint.Proto {
	case "trojan":
		if err := trojan.DialTLS(conn, target, endpoint.pass); err != nil {
			conn.Close()
			return nil, err
		}
		return utils.WithUpstream(conn, upAddr), nil
	case "vmess":
		vconn, err := vmess.Dial(conn, target, vmess.ClientConfig{
			UUID:     endpoint.pass,
			Security: vmess.SecurityAESGCM,
		})
		if err != nil {
			conn.Close()
			return nil, err
		}
		return utils.WithUpstream(vconn, upAddr), nil
	case "ss":
		spec, err := ss.NewCipherSpec(endpoint.ssMethod, endpoint.ssKey)
		if err != nil {
			conn.Close()
			return nil, err
		}
		ssConn, err := ss.WrapClientConn(conn, spec)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if err := ss.WriteAddr(ssConn, target); err != nil {
			ssConn.Close()
			return nil, err
		}
		return utils.WithUpstream(ssConn, upAddr), nil
	case "socks":
		parentBound, err := socks5ConnectAuth(conn, target, endpoint.user, endpoint.pass)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if bound != nil {
			*bound = parentBound
		}
	default: // http
		tunnelConn, err := httpConnectAuth(conn, target, endpoint.proxyCredentials)
		if err != nil {
			conn.Close()
			return nil, err
		}
		conn = tunnelConn
	}
	return utils.WithUpstream(conn, upAddr), nil
}

type parentEndpoint struct {
	utils.UpstreamEndpoint
	proxyCredentials
	ssMethod string
	ssKey    string
	luminati bool
}

type proxyCredentials struct {
	user, pass string
	present    bool
	malformed  bool // Only interpreted when the selected parent uses the client's HTTP field.
}

var errMalformedClientAuth = errors.New("malformed client Proxy-Authorization")

func (c proxyCredentials) basicAuthorization() string {
	if !c.present {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.user+":"+c.pass))
}

func (ep parentEndpoint) acceptsClientCredentials() bool {
	return ep.Proto == "http" || ep.Proto == "socks"
}

// Only a parent selected from -P is eligible for the client credential row
// of README 6.6. A per-request routing result may supply its own credentials.
func (s *Service) selectedParent(raw string, fromConfiguredPool bool, client proxyCredentials) (parentEndpoint, error) {
	ep, err := parseParentEndpoint(raw, s.cfg.ParentProto)
	if err != nil {
		return parentEndpoint{}, err
	}
	if ep.luminati {
		return parentEndpoint{}, errors.New("SPS upstream luminati mode is unsupported; use a standard HTTP CONNECT, SOCKS5, or Shadowsocks upstream")
	}
	if !ep.present {
		if s.cfg.ParentAuth != "" {
			ep.user, ep.pass, _ = strings.Cut(s.cfg.ParentAuth, ":")
			ep.present = true
		} else if fromConfiguredPool && !s.localCredentialAuth && ep.acceptsClientCredentials() {
			if client.malformed {
				return parentEndpoint{}, errMalformedClientAuth
			}
			ep.proxyCredentials = client
		}
	}
	if ep.present && ep.Proto == "socks" && (ep.user == "" || ep.pass == "") {
		return parentEndpoint{}, fmt.Errorf("SOCKS5 requires a nonempty username and password")
	}
	if ep.present && ep.Proto == "http" {
		isControl := func(r rune) bool { return r < ' ' || r == 0x7f }
		if strings.Contains(ep.user, ":") || strings.ContainsFunc(ep.user, isControl) || strings.ContainsFunc(ep.pass, isControl) {
			return parentEndpoint{}, fmt.Errorf("credentials cannot be represented as HTTP Basic")
		}
	}
	return ep, nil
}

func parseParentEndpoint(raw, defaultProto string) (parentEndpoint, error) {
	proto := strings.ToLower(strings.TrimSpace(defaultProto))
	if proto == "" {
		proto = "http"
	} else if proto == "socks5" {
		proto = "socks"
	}
	p, err := utils.ParseUpstreamEndpoint(raw, proto)
	if err != nil {
		return parentEndpoint{}, err
	}
	ep := parentEndpoint{
		UpstreamEndpoint: p,
		proxyCredentials: proxyCredentials{user: p.User, pass: p.Pass, present: p.HasAuth},
	}
	if ep.Proto == "ss" {
		ep.ssMethod = ep.user
		ep.ssKey = ep.pass
	}
	if luminati := strings.TrimSpace(p.RawQuery.Get("luminati")); luminati != "" {
		ep.luminati = strings.EqualFold(luminati, "true") || luminati == "1"
	}
	return ep, nil
}

func httpConnect(conn net.Conn, host string) (net.Conn, error) {
	return httpConnectAuth(conn, host, proxyCredentials{})
}

func httpConnectAuth(conn net.Conn, host string, credentials proxyCredentials) (net.Conn, error) {
	normalizedHost, err := utils.NormalizeHTTPAuthority(host, 0)
	if err != nil {
		return nil, err
	}
	host = normalizedHost
	headers := ""
	if authorization := credentials.basicAuthorization(); authorization != "" {
		headers = "Proxy-Authorization: " + authorization + "\r\n"
	}
	request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", host, host, headers)
	if err := utils.WriteFull(conn, []byte(request)); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	if err := utils.ReadConnectReply(br, utils.ProxyHeaderLimit); err != nil {
		return nil, err
	}
	return &utils.ReaderConn{Conn: conn, Reader: br}, nil
}

func socks5ConnectAuth(conn net.Conn, target, user, pass string) (net.Addr, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	portNumber, err := strconv.Atoi(portStr)
	if err != nil || portNumber <= 0 || portNumber > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	address, err := encodeSocksAddress(host)
	if err != nil {
		return nil, err
	}
	return wire.Connect(conn, address, uint16(portNumber), user, pass)
}

func hasSocksMethod(methods []byte, method byte) bool {
	for _, offered := range methods {
		if offered == method {
			return true
		}
	}
	return false
}

func encodeSocksAddress(host string) ([]byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return append([]byte{0x01}, ip4...), nil
		}
		return append([]byte{0x04}, ip.To16()...), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid target host length %d", len(host))
	}
	address := []byte{0x03, byte(len(host))}
	return append(address, host...), nil
}

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", err
		}
		if lb[0] == 0 {
			return "", fmt.Errorf("empty socks5 domain")
		}
		d := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, d); err != nil {
			return "", err
		}
		return string(d), nil
	}
	return "", fmt.Errorf("unknown atyp %d", atyp)
}

// peekConn re-inserts already-read bytes at the front of reads.
type peekConn struct {
	net.Conn
	peeked []byte
	off    int
}

func (c *peekConn) CloseWrite() error { return utils.CloseWrite(c.Conn) }

func (c *peekConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(c.Conn, r)
}

func (c *peekConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	for c.off < len(c.peeked) {
		n, err := w.Write(c.peeked[c.off:])
		c.off += n
		written += int64(n)
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

func (c *peekConn) Read(b []byte) (int, error) {
	if c.off < len(c.peeked) {
		n := copy(b, c.peeked[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(b)
}
