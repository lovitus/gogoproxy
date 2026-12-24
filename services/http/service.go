// Package http implements a full-featured HTTP/HTTPS forward proxy.
package http

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"goproxy/auth"
	"goproxy/filter"
	"goproxy/geoip"
	"goproxy/geosite"
	"goproxy/lb"
	"goproxy/transparent"
	"goproxy/transport"
	"goproxy/utils"
)

// Config holds all parameters for the HTTP proxy service.
type Config struct {
	LocalWS, ParentWS utils.WSCipherConfig
	LocalTCPS         utils.StreamCipherConfig
	ParentTCPS        utils.StreamCipherConfig
	LocalTLSSingle    bool
	// Listening
	LocalAddrs []string // parsed from -p
	LocalType  string   // tcp | tls | kcp

	// TLS
	CertFile  string
	KeyFile   string
	CertBytes []byte
	KeyBytes  []byte
	CABytes   []byte

	// Upstream / parent
	ParentAddrs     []string // parsed from -P (multiple for LB)
	ParentType      string   // tcp | tls | kcp | ssh | ws
	ParentTLSSingle bool

	// SSH upstream options
	SSHUser          string
	SSHPass          string
	SSHKey           string
	SSHKeyPassphrase string
	SSHKnownHosts    string
	SSHHostKeySHA256 string

	// Smart routing
	Always        bool   // always use parent
	Intelligent   string // intelligent | direct | parent
	ProbeInterval time.Duration
	ProbeTimeout  time.Duration
	BlockedFile   string // domain → use parent
	DirectFile    string // domain → go direct
	StopFile      string
	OnlyFile      string
	StopPortFile  string
	GeoIPFile     string // MaxMind MMDB for GeoIP routing
	GeoSiteFile   string // GeoSite domain list for routing
	GeoCountry    string // ISO country code: route matching IPs/domains via parent

	// Auth
	AuthFile      string
	AuthPairs     []string // user:pass from -a flags
	AuthURL       string
	AuthProxy     string
	AuthNoUser    bool
	AuthCache     time.Duration
	AuthFailCache time.Duration

	// Rate / connection limits (commercial features)
	RateLimit    int64 // bytes/sec per connection, 0 = unlimited
	MaxConns     int64 // max concurrent connections, 0 = unlimited
	MaxConnsRate int64

	// Load balancing
	LBMethod             string
	LBTimeout            time.Duration
	LBRetryTime          time.Duration
	LBHashTarget         bool
	LBOnlyHA             bool
	LBDisableHealthCheck bool

	// Custom encryption / compression
	EncryptKey       string
	Compress         bool
	LocalEncryptKey  string
	ParentEncryptKey string
	LocalCompress    bool
	ParentCompress   bool
	ParentAuth       string

	// KCP
	KCPKey    string
	KCPConfig *transport.KCPConfig

	// IP filter
	IPAllowFile string
	IPDenyFile  string
	IPLimitFile string

	// Misc
	GatewayIP         string
	LocalBindIPs      []string
	Timeout           time.Duration
	HTTPHeaderBuffer  int
	HTTPHeaderTimeout time.Duration
	DisableProxyHost  bool
	DNSAddresses      []string
	DNSTTL            time.Duration
	DNSInterface      string
	HostsFile         string

	// Traffic / control callbacks
	TrafficURL      string
	TrafficMode     string
	TrafficInterval time.Duration
	FastGlobal      bool
	ControlURL      string
	ControlSleep    time.Duration
	ControlGzip     bool

	// Outbound binding / jumper
	BindListen  bool
	BindIPs     []string
	BindRefresh time.Duration
	Jumper      string
}

// Service is the HTTP proxy service.
type Service struct {
	lifecycle           sync.Mutex
	stopped             bool
	workers             sync.WaitGroup
	kcpSessions         transport.KCPSessionPool
	cfg                 Config
	resolver            *utils.DNSResolver
	listeners           []net.Listener
	balancer            *lb.Balancer
	domFilt             *filter.DomainFilter
	reachability        *filter.Reachability
	access              *filter.AccessFilter
	ipFilt              *filter.IPFilter
	geoIPReader         *geoip.Reader
	geoSiteList         *geosite.List
	authn               auth.Authenticator
	localCredentialAuth bool
	userLimit           *auth.UserConnLimiter
	ipLimit             *auth.UserConnLimiter
	connRate            *utils.ConnRateLimiter
	keyRate             *utils.KeyedConnRateLimiter
	byteRate            *utils.KeyedByteRateLimiter
	control             *utils.ControlManager
	connLimit           *utils.ConcurrentLimiter
	bindSelector        *utils.BindSelector
	loopGuard           *utils.ProxyLoopGuard
	originalDst         func(net.Conn) (string, error)
	cancel              context.CancelFunc
}

func New(cfg Config) (*Service, error) {
	jumper, err := utils.ParseParentJumper(cfg.Jumper, cfg.ParentType, cfg.ParentAddrs...)
	if err != nil {
		return nil, err
	}
	for _, raw := range cfg.ParentAddrs {
		addr, _ := utils.SplitUpstreamWeight(raw)
		if ep, parseErr := utils.ParseUpstreamEndpoint(addr, "http"); parseErr == nil && ep.IsLuminati() {
			return nil, errors.New("HTTP upstream luminati mode is unsupported; use a standard HTTP CONNECT upstream")
		}
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Intelligent))
	if mode != "" && mode != "intelligent" && mode != "direct" && mode != "parent" {
		return nil, fmt.Errorf("invalid intelligent mode %q", cfg.Intelligent)
	}
	if cfg.MaxConns < 0 || cfg.MaxConnsRate < 0 || cfg.RateLimit < 0 {
		return nil, fmt.Errorf("http connection and rate limits cannot be negative")
	}
	if cfg.HTTPHeaderBuffer < 0 || cfg.HTTPHeaderTimeout < 0 {
		return nil, fmt.Errorf("http header buffer and timeout cannot be negative")
	}
	if !lb.ValidMethod(lb.Method(cfg.LBMethod)) {
		return nil, fmt.Errorf("invalid load-balance method %q", cfg.LBMethod)
	}
	if err := utils.ValidateTrafficMode(cfg.TrafficMode); err != nil {
		return nil, err
	}
	resolver, err := utils.NewProxyDNSResolverWithHosts(cfg.DNSAddresses, cfg.DNSTTL, cfg.DNSInterface, cfg.HostsFile)
	if err != nil {
		return nil, err
	}
	s := &Service{
		cfg:          cfg,
		originalDst:  transparent.OriginalDst,
		resolver:     resolver,
		userLimit:    auth.NewUserConnLimiter(),
		ipLimit:      auth.NewUserConnLimiter(),
		connRate:     utils.NewConnRateLimiter(cfg.MaxConnsRate),
		connLimit:    utils.NewConcurrentLimiter(cfg.MaxConns),
		keyRate:      utils.NewKeyedConnRateLimiter(),
		byteRate:     utils.NewKeyedByteRateLimiter(),
		control:      utils.NewControlManagerProxyGzip(cfg.ControlURL, cfg.ControlSleep, cfg.AuthProxy, cfg.ControlGzip),
		bindSelector: utils.NewBindSelector(cfg.BindListen, cfg.BindIPs, cfg.BindRefresh),
	}
	if err := s.bindSelector.Validate(); err != nil {
		return nil, err
	}
	s.loopGuard = utils.NewProxyLoopGuard(append(splitGatewayIPs(cfg.GatewayIP), cfg.LocalBindIPs...), s.bindSelector, s.resolver, cfg.Timeout)
	keepGeoIP := false
	defer func() {
		if !keepGeoIP && s.geoIPReader != nil {
			_ = s.geoIPReader.Close()
		}
	}()

	// Domain filter
	s.domFilt = filter.NewDomainFilter(cfg.BlockedFile, cfg.DirectFile)
	if mode == "intelligent" && len(cfg.ParentAddrs) > 0 && !cfg.Always {
		s.reachability = filter.NewReachability(cfg.ProbeInterval, cfg.ProbeTimeout)
	}
	s.access = filter.NewAccessFilter(cfg.OnlyFile, cfg.StopFile, cfg.StopPortFile)

	// IP filter
	s.ipFilt = filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile)

	// GeoIP / GeoSite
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

	// Auth
	var fileAuth *auth.FileAuth
	var staticAuth *auth.StaticAuth
	s.localCredentialAuth = cfg.AuthURL != "" || cfg.AuthFile != "" || len(cfg.AuthPairs) > 0
	if cfg.AuthFile != "" {
		fa, err := auth.NewFileAuth(cfg.AuthFile)
		if err != nil {
			return nil, fmt.Errorf("auth file: %w", err)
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
		if cfg.IPLimitFile != "" && !s.localCredentialAuth {
			s.cfg.AuthNoUser = true
		}
	}

	// Load balancer
	if len(cfg.ParentAddrs) > 0 {
		method := lb.Method(cfg.LBMethod)
		if method == "" {
			method = lb.RoundRobin
		}
		// v15.2 creates the HTTP heartbeat group before installing custom DNS.
		// The parent transport still carries the service resolver for QUIC.
		s.balancer = lb.NewWithProbe(cfg.ParentAddrs, method, cfg.LBHashTarget, cfg.LBOnlyHA,
			cfg.LBRetryTime, cfg.LBTimeout, lb.ProbeRoute{Jumper: jumper,
				Bind: s.bindSelector, Listeners: cfg.LocalAddrs, Parent: s.parentTransport(), ProxyProtocol: "http",
				DisableHealthCheck: cfg.LBDisableHealthCheck})
	}
	s.control.SetInvalidator(func(user, ip string) { auth.InvalidateCache(s.authn, user, ip) })
	keepGeoIP = true
	return s, nil
}

func (s *Service) Start(ctx context.Context) (startErr error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.cancel != nil || s.stopped {
		return fmt.Errorf("http service already started or stopped")
	}
	defer func() {
		if startErr != nil {
			s.stopLocked()
		}
	}()
	if len(s.cfg.LocalAddrs) == 0 {
		return fmt.Errorf("http requires at least one local listen address")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel

	localKey := s.cfg.LocalEncryptKey
	if localKey == "" {
		localKey = s.cfg.EncryptKey
	}
	localCompress := s.cfg.LocalCompress || s.cfg.Compress
	lOpts := transport.Options{
		TLSSingle:  s.cfg.LocalTLSSingle,
		HTTP2Proxy: true,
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
		return fmt.Errorf("create listener: %w", err)
	}

	for _, addr := range s.cfg.LocalAddrs {
		ln, err := lner.Listen(ctx, addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		s.listeners = append(s.listeners, ln)
	}
	s.control.Start(ctx)
	if s.reachability != nil {
		s.workers.Go(func() { s.reachability.RunTCP(ctx) })
	}
	for _, ln := range s.listeners {
		utils.Info("http proxy listening on %s", ln.Addr())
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
	for _, ln := range s.listeners {
		ln.Close()
	}
	s.kcpSessions.Close()
	s.workers.Wait()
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
			utils.Warn("http accept: %v", err)
			if !errors.As(err, &netErr) || !netErr.Temporary() {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.connRate.Allow() {
			conn.Close()
			continue
		}
		if !s.ipFilt.Allow(conn.RemoteAddr().String()) {
			utils.Info("http: IP blocked: %s", conn.RemoteAddr())
			conn.Close()
			continue
		}
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.handleConn(ctx, conn)
		}()
	}
}

func (s *Service) handleConn(ctx context.Context, conn net.Conn) {
	ctx = transport.InboundContext(ctx, conn)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	timeout := s.cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return
	}
	if stream, ok := conn.(*transport.HTTP2ProxyConn); ok {
		s.serveRequest(ctx, conn, nil, stream.Request, timeout)
		return
	}
	if s.cfg.HTTPHeaderTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(s.cfg.HTTPHeaderTimeout)); err != nil {
			return
		}
	}

	headerBuf := s.cfg.HTTPHeaderBuffer
	if headerBuf < 64 {
		headerBuf = 4096
	}
	br := bufio.NewReaderSize(conn, headerBuf)
	if first, peekErr := br.Peek(1); peekErr == nil && first[0] == 0x16 {
		tlsBR := bufio.NewReaderSize(br, utils.MaxPeekClientHello)
		if host, tlsHello, err := utils.PeekTLSClientHello(tlsBR); tlsHello {
			if err != nil {
				utils.Warn("http transparent TLS from %s: %v", conn.RemoteAddr(), err)
				return
			}
			target := ""
			original, originalErr := s.originalDst(conn)
			if originalErr == nil && !sameTCPDestination(original, conn.LocalAddr().String()) {
				target = original
			}
			if host != "" {
				port := "443"
				if _, originalPort, splitErr := net.SplitHostPort(target); splitErr == nil {
					port = originalPort
				}
				target = net.JoinHostPort(host, port)
			}
			if target == "" {
				utils.Warn("http transparent TLS from %s has neither SNI nor original destination", conn.RemoteAddr())
				return
			}
			if s.cfg.HTTPHeaderTimeout > 0 {
				if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
					return
				}
			}
			s.handleTransparentTLS(ctx, &utils.ReaderConn{Conn: conn, Reader: tlsBR}, target)
			return
		}
		br = tlsBR
	}
	br, err := utils.BufferedProxyRequestSize(br, utils.ProxyHeaderLimit, s.cfg.HTTPHeaderBuffer)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if s.cfg.HTTPHeaderTimeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return
		}
	}
	if req.Method == http.MethodConnect && (req.ContentLength > 0 || len(req.TransferEncoding) != 0) {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	var client net.Conn = conn
	if req.Method == http.MethodConnect {
		client = &utils.ReaderConn{Conn: conn, Reader: br}
	}
	s.serveRequest(ctx, client, br, req, timeout)
}

func (s *Service) serveRequest(ctx context.Context, conn net.Conn, br *bufio.Reader, req *http.Request, timeout time.Duration) {
	host, err := utils.HTTPProxyTarget(req)
	if err != nil && req.Method != http.MethodConnect && req.ProtoMajor == 1 && req.ProtoMinor == 0 && req.Host == "" && (req.URL == nil || req.URL.Host == "") {
		if original, origErr := s.originalDst(conn); origErr == nil && !sameTCPDestination(original, conn.LocalAddr().String()) {
			host = original
			req.Host = original
			if req.URL != nil {
				req.URL.Host = original
			}
			err = nil
		}
	}
	if err != nil {
		_ = utils.WriteProxyStatus(conn, http.StatusBadRequest)
		return
	}

	var policy auth.Result
	var releaseUser func()
	var releaseIP func()
	var user string
	if s.authn != nil {
		apiConfigured := s.cfg.AuthURL != ""
		var pass string
		var valid bool
		user, pass, valid = auth.CheckProxyBasicAuth(req.Header.Values("Proxy-Authorization"), !s.cfg.AuthNoUser, apiConfigured)
		if !valid && s.localCredentialAuth {
			_ = utils.WriteProxyStatus(conn, http.StatusProxyAuthRequired)
			return
		}
		policy, err = auth.AuthenticateConn(s.authn, conn, auth.Request{
			Context: ctx, User: user, Pass: pass, Target: utils.HTTPAuthTarget(req, host), Service: "http",
		}, apiConfigured, timeout)
		if err != nil || !policy.OK {
			_ = utils.WriteProxyStatus(conn, http.StatusProxyAuthRequired)
			return
		}
		var acquired bool
		releaseUser, acquired = s.userLimit.Acquire(user, policy.UserConns)
		if !acquired {
			_ = utils.WriteProxyStatus(conn, http.StatusTooManyRequests)
			return
		}
		defer releaseUser()
		srcIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		releaseIP, acquired = s.ipLimit.Acquire(srcIP, policy.IPConns)
		if !acquired {
			_ = utils.WriteProxyStatus(conn, http.StatusTooManyRequests)
			return
		}
		defer releaseIP()
		if (user != "" && !s.keyRate.Allow("user:"+user, policy.UserQPS)) || !s.keyRate.Allow("ip:"+srcIP, policy.IPQPS) {
			_ = utils.WriteProxyStatus(conn, http.StatusTooManyRequests)
			return
		}
	}
	if !s.access.Allow(host) {
		_ = utils.WriteProxyStatus(conn, http.StatusForbidden)
		return
	}
	if !policy.AcquireServiceConn(user, s.connLimit) {
		return
	}
	defer s.connLimit.Release()
	ctx, unregisterControl := s.control.RegisterContext(ctx, conn, user)
	defer unregisterControl()

	if req.Method == http.MethodConnect {
		s.handleConnect(ctx, conn, host, user, policy, timeout)
	} else {
		s.handleHTTP(ctx, conn, br, req, host, user, policy)
	}
}

func sameTCPDestination(a, b string) bool {
	aHost, aPort, aErr := net.SplitHostPort(a)
	bHost, bPort, bErr := net.SplitHostPort(b)
	return aErr == nil && bErr == nil && aPort == bPort && sameHostLiteral(aHost, bHost)
}

func (s *Service) handleTransparentTLS(ctx context.Context, client net.Conn, host string) {
	if !s.access.Allow(host) {
		return
	}

	var policy auth.Result
	var releaseUser, releaseIP func()
	srcIP, _, _ := net.SplitHostPort(client.RemoteAddr().String())
	if s.authn != nil {
		if !s.cfg.AuthNoUser {
			return
		}
		var err error
		policy, err = auth.AuthenticateRequest(s.authn, auth.Request{
			Context:    ctx,
			SrcIP:      srcIP,
			ClientAddr: client.RemoteAddr().String(),
			LocalAddr:  client.LocalAddr().String(),
			Target:     host,
			Service:    "http",
		})
		if err != nil || !policy.OK {
			return
		}
		var acquired bool
		releaseUser, acquired = s.userLimit.Acquire("", policy.UserConns)
		if !acquired {
			return
		}
		defer releaseUser()
		releaseIP, acquired = s.ipLimit.Acquire(srcIP, policy.IPConns)
		if !acquired {
			return
		}
		defer releaseIP()
		if !s.keyRate.Allow("ip:"+srcIP, policy.IPQPS) {
			return
		}
	}
	if !policy.AcquireServiceConn("", s.connLimit) {
		return
	}
	defer s.connLimit.Release()
	ctx, unregisterControl := s.control.RegisterContext(ctx, client, "")
	defer unregisterControl()

	target, err := s.dialRequest(ctx, client, host, policy, false)
	if err != nil {
		utils.Warn("http transparent TLS dial %s: %v", host, err)
		return
	}
	if s.authn != nil {
		release := auth.TrackEstablishedTCP("", client.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}
	client.SetDeadline(time.Time{})
	totalLimiter, releaseTotal := s.acquireTotalLimiter("", client.RemoteAddr().String(), client.LocalAddr().String(), policy)
	defer releaseTotal()
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "http",
		ClientAddr:    client.RemoteAddr().String(),
		ServerAddr:    client.LocalAddr().String(),
		TargetAddr:    host,
		OutLocalAddr:  utils.ConnAddr(target, true),
		OutRemoteAddr: utils.ConnAddr(target, false),
		Upstream:      utils.ConnUpstream(target),
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	up, down := utils.RelayContext(ctx, client, target, s.effectiveRateLimit(policy), totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) handleConnect(ctx context.Context, client net.Conn, host, user string, policy auth.Result, timeout time.Duration) {
	target, err := s.dialRequest(ctx, client, host, policy, false)
	_, http2 := client.(*transport.HTTP2ProxyConn)
	if !http2 && errors.Is(err, utils.ErrUnresolvedDNSAlias) {
		// The v15.2 HTTP/1 entry retries before sending a CONNECT status.
		// An HTTP/2 handler must send an explicit error before its stream closes.
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(time.Second, timeout)):
		}
		target, err = s.dialRequest(ctx, client, host, policy, false)
	}
	if err != nil {
		if http2 || !errors.Is(err, utils.ErrUnresolvedDNSAlias) {
			_ = utils.WriteProxyStatus(client, http.StatusBadGateway)
		}
		utils.Warn("http CONNECT dial %s: %v", host, err)
		return
	}
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(user, client.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}

	if err := utils.WriteProxyStatus(client, http.StatusOK); err != nil {
		_ = target.Close()
		return
	}
	client.SetDeadline(time.Time{}) // reset deadline for tunnel

	utils.Debug("http CONNECT tunnel: %s <-> %s", client.RemoteAddr(), host)
	rateLimit := s.effectiveRateLimit(policy)
	totalLimiter, releaseTotal := s.acquireTotalLimiter(user, client.RemoteAddr().String(), client.LocalAddr().String(), policy)
	defer releaseTotal()
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "http",
		Username:      user,
		ClientAddr:    client.RemoteAddr().String(),
		ServerAddr:    client.LocalAddr().String(),
		TargetAddr:    host,
		OutLocalAddr:  utils.ConnAddr(target, true),
		OutRemoteAddr: utils.ConnAddr(target, false),
		Upstream:      utils.ConnUpstream(target),
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	up, down := utils.RelayContext(ctx, client, target, rateLimit, totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) handleHTTP(ctx context.Context, client net.Conn, br *bufio.Reader, req *http.Request, host, user string, policy auth.Result) {
	target, err := s.dialRequest(ctx, client, host, policy, utils.CanForwardHTTPProxyRequest(req))
	if err != nil {
		fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		utils.Warn("http dial %s: %v", host, err)
		return
	}
	defer target.Close()
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(user, client.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}

	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}

	totalLimiter, releaseTotal := s.acquireTotalLimiter(user, client.RemoteAddr().String(), client.LocalAddr().String(), policy)
	defer releaseTotal()
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "http",
		Username:      user,
		ClientAddr:    client.RemoteAddr().String(),
		ServerAddr:    client.LocalAddr().String(),
		TargetAddr:    host,
		OutLocalAddr:  utils.ConnAddr(target, true),
		OutRemoteAddr: utils.ConnAddr(target, false),
		Upstream:      utils.ConnUpstream(target),
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	buffered := &utils.ReaderConn{Conn: client, Reader: br}
	if err := utils.ForwardHTTPRequest(ctx, buffered, target, req, s.effectiveRateLimit(policy), totalLimiter, traffic, s.cfg.Timeout); err != nil {
		utils.Debug("http forward %s: %v", host, err)
	}
}

func (s *Service) dialRequest(ctx context.Context, client net.Conn, host string, policy auth.Result, forwardHTTP bool) (net.Conn, error) {
	return utils.DialForProxyReply(client, s.cfg.Timeout, func() (net.Conn, error) {
		return s.dialTarget(ctx, host, client.RemoteAddr().String(), client.LocalAddr().String(), policy, forwardHTTP)
	})
}

// dialTarget determines how to connect to the target: direct or via upstream.
func (s *Service) dialTarget(ctx context.Context, host, clientAddr, listenerAddr string, policy auth.Result, forwardHTTP bool) (net.Conn, error) {
	gateway := s.isGatewayTarget(host)
	if gateway && s.isGatewayListenTarget(host, listenerAddr) {
		return nil, fmt.Errorf("refusing proxy loop to configured gateway %s", host)
	}
	if s.loopGuard.Matches(ctx, listenerAddr, host) {
		return nil, fmt.Errorf("refusing proxy loop to %s", host)
	}
	decision := filter.DecisionUnknown
	if s.cfg.Always {
		decision = filter.DecisionProxy
	} else {
		decision = s.domFilt.Decide(host)
		if decision == filter.DecisionUnknown && s.geoSiteList != nil && s.geoSiteList.Match(host) {
			decision = filter.DecisionProxy
		}
		if decision == filter.DecisionUnknown && s.geoIPReader != nil && s.cfg.GeoCountry != "" {
			geoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			cc, _ := s.geoIPReader.LookupCountryWithResolver(geoCtx, s.resolver, host)
			cancel()
			if strings.EqualFold(cc, s.cfg.GeoCountry) {
				decision = filter.DecisionProxy
			}
		}
	}

	if s.balancer == nil {
		decision = filter.DecisionDirect
	}
	if policy.Upstream != "" {
		decision = filter.DecisionProxy
	}
	if decision == filter.DecisionUnknown {
		decision = filter.UnlistedDecision(s.cfg.Intelligent)
	}
	if gateway {
		decision = filter.DecisionDirect
	}

	if decision == filter.DecisionProxy {
		return s.dialViaParent(ctx, host, clientAddr, listenerAddr, policy, forwardHTTP)
	}
	outgoing, err := s.effectiveLocalIP(listenerAddr, host, policy)
	if err != nil {
		return nil, err
	}
	if decision == filter.DecisionUnknown && s.reachability.DecideContext(ctx, host, outgoing, s.resolver) == filter.DecisionProxy {
		return s.dialViaParent(ctx, host, clientAddr, listenerAddr, policy, forwardHTTP)
	}
	return s.loopGuard.DialDirectTCP(ctx, s.resolver, listenerAddr, host, outgoing, s.cfg.Timeout)
}

func (s *Service) isGatewayTarget(target string) bool {
	targetHost, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	for _, gateway := range splitGatewayIPs(s.cfg.GatewayIP) {
		if sameHostLiteral(targetHost, gateway) {
			return true
		}
	}
	return false
}

func (s *Service) isGatewayListenTarget(target, listenerAddr string) bool {
	_, targetPort, err := net.SplitHostPort(target)
	if err != nil || targetPort == "" {
		return false
	}
	if _, listenerPort, err := net.SplitHostPort(listenerAddr); err == nil && listenerPort == targetPort {
		return true
	}
	for _, addr := range s.cfg.LocalAddrs {
		if _, port, err := net.SplitHostPort(addr); err == nil && port == targetPort {
			return true
		}
	}
	return false
}

func splitGatewayIPs(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(field); err == nil {
			field = host
		}
		out = append(out, strings.Trim(field, "[]"))
	}
	return out
}

func sameHostLiteral(a, b string) bool {
	a = strings.Trim(strings.TrimSpace(a), "[]")
	b = strings.Trim(strings.TrimSpace(b), "[]")
	if a == "" || b == "" {
		return false
	}
	if ipA := net.ParseIP(a); ipA != nil {
		if ipB := net.ParseIP(b); ipB != nil {
			return ipA.Equal(ipB)
		}
	}
	return strings.EqualFold(a, b)
}

func (s *Service) parentTransport() transport.Options {
	return transport.Options{
		Type: s.cfg.ParentType, HTTP2Proxy: true, WSCipher: s.cfg.ParentWS,
		TCPSCipher: s.cfg.ParentTCPS,
		CertFile:   s.cfg.CertFile, KeyFile: s.cfg.KeyFile, CertBytes: s.cfg.CertBytes, KeyBytes: s.cfg.KeyBytes, CABytes: s.cfg.CABytes,
		TLSSingle: s.cfg.ParentTLSSingle, EncryptKey: s.cfg.ParentEncryptKey, Compress: s.cfg.ParentCompress,
		KCPKey: s.cfg.KCPKey, KCPConfig: s.cfg.KCPConfig, KCPSessions: &s.kcpSessions,
		SSHUser: s.cfg.SSHUser, SSHPass: s.cfg.SSHPass, SSHKey: s.cfg.SSHKey, SSHKeyPassphrase: s.cfg.SSHKeyPassphrase,
		SSHKnownHosts: s.cfg.SSHKnownHosts, SSHHostKeySHA256: s.cfg.SSHHostKeySHA256,
		Timeout: s.cfg.Timeout, Jumper: s.cfg.Jumper, Resolver: s.resolver,
	}
}

func (s *Service) dialViaParent(ctx context.Context, host, clientAddr, listenerAddr string, policy auth.Result, forwardHTTP bool) (net.Conn, error) {
	upstreamAddr, selected, err := s.balancer.SelectParent(policy.Upstream, clientAddr, host)
	if err != nil {
		return nil, err
	}
	endpoint, err := utils.ParseUpstreamEndpoint(upstreamAddr, "http")
	if err != nil {
		return nil, err
	}
	if endpoint.IsLuminati() {
		return nil, errors.New("HTTP upstream luminati mode is unsupported; use a standard HTTP CONNECT upstream")
	}
	if endpoint.Proto != "http" && endpoint.Proto != "h2" && endpoint.Proto != "h2c" {
		return nil, fmt.Errorf("http service requires HTTP upstream, got %s", endpoint.Proto)
	}
	source, err := s.effectiveLocalIP(listenerAddr, cmp.Or(s.cfg.Jumper, endpoint.Addr), auth.Result{})
	if err != nil {
		return nil, err
	}
	pOpts := s.parentTransport().WithUpstream(endpoint)
	pOpts.LocalIP = source
	pOpts.SSHHost, pOpts.SSHPort = upstreamHost(endpoint.Addr), upstreamPort(endpoint.Addr)
	parentType, timeout := pOpts.Type, pOpts.Timeout
	destination := endpoint.DialAddress(parentType)
	if parentType == "ssh" {
		destination = host
	}
	conn, err := selected.Dial(ctx, pOpts, destination)
	if err != nil {
		return nil, fmt.Errorf("dial HTTP upstream: %w", err)
	}
	conn = selected.Track(conn)
	if parentType == "ssh" {
		return utils.WithUpstream(conn, upstreamAddr), nil
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	defer conn.SetDeadline(time.Time{})

	pUser, pPass := endpoint.User, endpoint.Pass
	if pUser == "" && pPass == "" {
		pUser, pPass = parseParentAuth(s.cfg.ParentAuth)
	}
	if pOpts.UsesHTTP2Proxy() {
		connect := transport.H2CConnect
		if parentType == "h2" {
			connect = transport.H2Connect
		}
		h2conn, err := connect(conn, host, pUser, pPass)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return utils.WithUpstream(h2conn, upstreamAddr), nil
	}
	if forwardHTTP {
		return utils.WithHTTPForwardProxyOptions(conn, upstreamAddr, parentAuthorization(pUser, pPass), s.cfg.DisableProxyHost), nil
	}
	tunnelConn, err := httpConnectAuth(conn, host, pUser, pPass)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return utils.WithUpstream(tunnelConn, upstreamAddr), nil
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

// httpConnect sends HTTP CONNECT to an upstream HTTP proxy.
func httpConnect(conn net.Conn, host string) (net.Conn, error) {
	return httpConnectAuth(conn, host, "", "")
}

// httpConnectAuth sends HTTP CONNECT with optional Proxy-Authorization.
func httpConnectAuth(conn net.Conn, host, user, pass string) (net.Conn, error) {
	headers := ""
	if authorization := parentAuthorization(user, pass); authorization != "" {
		headers = "Proxy-Authorization: " + authorization + "\r\n"
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", host, host, headers)
	if err := utils.WriteFull(conn, []byte(req)); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	if err := utils.ReadConnectReply(br, utils.ProxyHeaderLimit); err != nil {
		return nil, err
	}
	return &utils.ReaderConn{Conn: conn, Reader: br}, nil
}

func parentAuthorization(user, pass string) string {
	if user == "" && pass == "" {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func parseParentAuth(auth string) (user, pass string) {
	if auth == "" {
		return "", ""
	}
	parts := strings.SplitN(auth, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return auth, ""
}

func upstreamHost(addr string) string {
	h, _, _ := net.SplitHostPort(addr)
	if h == "" {
		return addr
	}
	return h
}

func upstreamPort(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
