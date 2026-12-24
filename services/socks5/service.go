// Package socks5 implements a full SOCKS5 proxy supporting CONNECT and UDP ASSOCIATE.
package socks5

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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
	"goproxy/transport"
	"goproxy/utils"
)

const (
	socks5Ver      = 0x05
	noAuth         = 0x00
	userPassAuth   = 0x02
	noAcceptable   = 0xFF
	cmdConnect     = 0x01
	cmdUDPAssoc    = 0x03
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	repSuccess     = 0x00
	repFail        = 0x01
	repNotAllowed  = 0x02
	repNetUnreach  = 0x03
	repHostUnreach = 0x04
	repConnRefused = 0x05
	repCmdNotSupp  = 0x07
	repAddrNotSupp = 0x08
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
	ParentType        string
	ParentTLSSingle   bool
	SSHUser           string
	SSHPass           string
	SSHKey            string
	SSHKeyPassphrase  string
	SSHKnownHosts     string
	SSHHostKeySHA256  string
	BlockedFile       string
	DirectFile        string
	Always            bool
	Intelligent       string
	ProbeInterval     time.Duration
	GeoIPFile         string
	GeoSiteFile       string
	GeoCountry        string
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
	AuthFile          string
	AuthPairs         []string
	AuthURL           string
	AuthProxy         string
	AuthNoUser        bool
	AuthCache         time.Duration
	AuthFailCache     time.Duration
	UDPEnabled        bool
	UDPFixed          bool
	UDPPort           int
	UDPCompat         bool
	UDPIdle           time.Duration
	UDPPortCache      bool
	UDPKeyRule        string
	LBMethod          string
	LBTimeout         time.Duration
	LBRetryTime       time.Duration
	LBOnlyHA          bool
	LBHashTarget      bool
	BindListen        bool
	BindIPs           []string
	BindRefresh       time.Duration
	Jumper            string
}

type Service struct {
	kcpSessions         transport.KCPSessionPool
	cfg                 Config
	resolver            *utils.DNSResolver
	udpRoute            socksudp.Outbound
	lners               []net.Listener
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
	fixedUDP            *socksudp.Relay
	udpAssocCache       *socksudp.AssociationCache
	connLimit           *utils.ConcurrentLimiter
	bindSelector        *utils.BindSelector
	loopGuard           *utils.ProxyLoopGuard
	lifecycle           sync.Mutex
	workers             sync.WaitGroup
	stopped             bool
	cancel              context.CancelFunc
}

func New(cfg Config) (*Service, error) {
	jumper, err := utils.ParseParentJumper(cfg.Jumper, cfg.ParentType, cfg.ParentAddrs...)
	if err != nil {
		return nil, err
	}
	for _, raw := range cfg.ParentAddrs {
		addr, _ := utils.SplitUpstreamWeight(raw)
		if ep, parseErr := utils.ParseUpstreamEndpoint(addr, "socks"); parseErr == nil && ep.IsLuminati() {
			return nil, errors.New("SOCKS5 upstream luminati mode is unsupported; use a standard SOCKS5 upstream")
		}
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Intelligent))
	if mode != "" && mode != "intelligent" && mode != "direct" && mode != "parent" {
		return nil, fmt.Errorf("invalid intelligent mode %q", cfg.Intelligent)
	}
	if cfg.MaxConns < 0 || cfg.MaxConnsRate < 0 || cfg.RateLimit < 0 {
		return nil, fmt.Errorf("socks connection and rate limits cannot be negative")
	}
	if cfg.Timeout < 0 || cfg.UDPIdle < 0 {
		return nil, fmt.Errorf("socks timeouts cannot be negative")
	}
	if !lb.ValidMethod(lb.Method(cfg.LBMethod)) {
		return nil, fmt.Errorf("invalid load-balance method %q", cfg.LBMethod)
	}
	if err := utils.ValidateTrafficMode(cfg.TrafficMode); err != nil {
		return nil, err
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
	resolver, err := utils.NewProxyDNSResolverWithHosts(cfg.DNSAddresses, cfg.DNSTTL, cfg.DNSInterface, cfg.HostsFile)
	if err != nil {
		return nil, err
	}
	udpRoute := socksudp.Outbound{Jumper: jumper, Resolver: resolver}
	if cfg.UDPEnabled || cfg.UDPFixed {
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
	}
	if cfg.UDPPortCache {
		s.udpAssocCache = socksudp.NewAssociationCache(cfg.UDPIdle)
	}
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
	s.domFilt = filter.NewDomainFilter(cfg.BlockedFile, cfg.DirectFile)
	if mode == "intelligent" && len(cfg.ParentAddrs) > 0 && !cfg.Always {
		s.reachability = filter.NewReachability(cfg.ProbeInterval, cfg.Timeout)
	}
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

	s.localCredentialAuth = cfg.AuthURL != "" || cfg.AuthFile != "" || len(cfg.AuthPairs) > 0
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
		if cfg.IPLimitFile != "" && !s.localCredentialAuth {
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
				Bind: s.bindSelector, Listeners: cfg.LocalAddrs, Parent: s.parentTransport(), ProxyProtocol: "socks"})
	}
	s.control.SetInvalidator(func(user, ip string) { auth.InvalidateCache(s.authn, user, ip) })
	keepGeoIP = true
	return s, nil
}

func (s *Service) Start(ctx context.Context) (startErr error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.cancel != nil || s.stopped {
		return fmt.Errorf("socks service already started or stopped")
	}
	defer func() {
		if startErr != nil {
			s.stopLocked()
		}
	}()
	if len(s.cfg.LocalAddrs) == 0 {
		return fmt.Errorf("socks requires at least one local listen address")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	if s.cfg.UDPEnabled && s.cfg.UDPFixed {
		relay, err := listenFixedUDP(s.cfg.LocalAddrs, s.cfg.UDPPort, s.cfg.UDPCompat)
		if err != nil {
			return fmt.Errorf("socks5 UDP listen: %w", err)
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
	for _, addr := range s.cfg.LocalAddrs {
		ln, err := lner.Listen(ctx, addr)
		if err != nil {
			return fmt.Errorf("socks5 listen %s: %w", addr, err)
		}
		s.lners = append(s.lners, ln)
	}
	s.control.Start(ctx)
	if s.reachability != nil {
		s.workers.Go(func() { s.reachability.RunTCP(ctx) })
	}
	if s.fixedUDP != nil {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			if err := s.fixedUDP.Serve(ctx); err != nil && ctx.Err() == nil {
				utils.Warn("socks5 UDP relay: %v", err)
			}
		}()
	}
	for _, ln := range s.lners {
		utils.Info("socks5 proxy listening on %s", ln.Addr())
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

// ListenerAddrs returns the addresses currently bound by the service.
// A copy is returned so callers cannot mutate the service's listener state.
func (s *Service) ListenerAddrs() []string {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	addrs := make([]string, 0, len(s.lners))
	for _, listener := range s.lners {
		if listener != nil {
			addrs = append(addrs, listener.Addr().String())
		}
	}
	return addrs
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
			utils.Warn("socks5 accept: %v", err)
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
			s.handleConn(ctx, conn)
		}()
	}
}

func (s *Service) handleConn(ctx context.Context, conn net.Conn) {
	ctx = transport.InboundContext(ctx, conn)
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(s.handshakeTimeout())); err != nil {
		return
	}

	// --- Greeting ---
	// [VER(1), NMETHODS(1), METHODS(n)]
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if header[0] != socks5Ver {
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	// --- Method selection ---
	requireAuth := s.authn != nil && !s.cfg.AuthNoUser
	var policy auth.Result
	var user string
	var pass string
	var anonymous bool
	srcIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	switch {
	case (requireAuth || s.localCredentialAuth) && hasMethod(methods, userPassAuth):
		if err := utils.WriteFull(conn, []byte{socks5Ver, userPassAuth}); err != nil {
			return
		}
		var result auth.Result
		var ok bool
		user, pass, result, ok = s.doUserPassAuth(ctx, conn)
		if !ok {
			return
		}
		policy = result
	case !requireAuth && hasMethod(methods, noAuth):
		anonymous = true
		if s.authn != nil {
			result, err := s.authenticateSOCKS(conn, auth.Request{Context: ctx})
			if err != nil || !result.OK {
				_ = utils.WriteFull(conn, []byte{socks5Ver, 0xff})
				return
			}
			policy = result
		}
	default:
		_ = utils.WriteFull(conn, []byte{socks5Ver, 0xff})
		return
	}
	quota, ok := auth.AcquireConnQuota(user, srcIP, policy.TCPQuota(user), s.userLimit, s.ipLimit, s.keyRate)
	if !ok {
		if anonymous {
			_ = utils.WriteFull(conn, []byte{socks5Ver, 0xff})
		}
		return
	}
	defer quota.Release()
	if anonymous {
		if err := utils.WriteFull(conn, []byte{socks5Ver, noAuth}); err != nil {
			return
		}
	}
	ctx, unregisterControl := s.control.RegisterContext(ctx, conn, user)
	defer unregisterControl()

	// --- Request ---
	// [VER(1), CMD(1), RSV(1), ATYP(1), DST, DSTPORT(2)]
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil {
		return
	}
	if reqHdr[0] != socks5Ver || reqHdr[2] != 0x00 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	host, err := readAddr(conn, atyp)
	if err != nil {
		sendReply(conn, repAddrNotSupp, nil)
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	switch cmd {
	case cmdConnect:
		if port == 0 {
			sendReply(conn, repHostUnreach, nil)
			return
		}
		if !s.access.Allow(target) {
			sendReply(conn, repNotAllowed, nil)
			return
		}
		if !policy.AcquireServiceConn(user, s.connLimit) {
			return
		}
		defer s.connLimit.Release()
		s.handleConnect(ctx, conn, target, user, policy)
	case cmdUDPAssoc:
		if s.cfg.UDPEnabled {
			udpPolicy, ok := s.authenticateUDPAssociate(ctx, conn, user, pass, policy, quota)
			if !ok {
				sendReply(conn, repNotAllowed, nil)
				return
			}
			if !udpPolicy.AcquireServiceConn(user, s.connLimit) {
				return
			}
			defer s.connLimit.Release()
			s.handleUDPAssoc(ctx, conn, target, user, udpPolicy)
		} else {
			sendReply(conn, repCmdNotSupp, nil)
		}
	default:
		sendReply(conn, repCmdNotSupp, nil)
	}
}

func (s *Service) authenticateSOCKS(conn net.Conn, req auth.Request) (auth.Result, error) {
	return auth.AuthenticateSOCKS(s.authn, conn, req, s.cfg.AuthURL != "", s.handshakeTimeout())
}

func (s *Service) doUserPassAuth(ctx context.Context, conn net.Conn) (string, string, auth.Result, bool) {
	// [VER(1), ULEN(1), USER, PLEN(1), PASS]
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", "", auth.Result{}, false
	}
	if hdr[0] != 0x01 || hdr[1] == 0 {
		_ = utils.WriteFull(conn, []byte{0x01, 0x01})
		return "", "", auth.Result{}, false
	}
	ulen := int(hdr[1])
	user := make([]byte, ulen)
	if _, err := io.ReadFull(conn, user); err != nil {
		return "", "", auth.Result{}, false
	}
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, plenBuf); err != nil {
		return "", "", auth.Result{}, false
	}
	if plenBuf[0] == 0 {
		_ = utils.WriteFull(conn, []byte{0x01, 0x01})
		return "", "", auth.Result{}, false
	}
	pass := make([]byte, int(plenBuf[0]))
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

func (s *Service) dialConnect(ctx context.Context, conn net.Conn, targetAddr string, policy auth.Result, bound *net.Addr, beforeAliasFallback func() error) (net.Conn, error) {
	if s.loopGuard.Matches(ctx, conn.LocalAddr().String(), targetAddr) {
		return nil, fmt.Errorf("refusing proxy loop to %s", targetAddr)
	}
	// Routing decision
	decision := filter.DecisionUnknown
	if s.cfg.Always {
		decision = filter.DecisionProxy
	} else {
		decision = s.domFilt.Decide(targetAddr)
		if decision == filter.DecisionUnknown && s.geoSiteList != nil && s.geoSiteList.Match(targetAddr) {
			decision = filter.DecisionProxy
		}
		if decision == filter.DecisionUnknown && s.geoIPReader != nil && s.cfg.GeoCountry != "" {
			geoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			cc, _ := s.geoIPReader.LookupCountryWithResolver(geoCtx, s.resolver, targetAddr)
			cancel()
			if strings.EqualFold(cc, s.cfg.GeoCountry) {
				decision = filter.DecisionProxy
			}
		}
	}
	if s.balancer == nil && policy.Upstream == "" {
		decision = filter.DecisionDirect
	}
	if policy.Upstream != "" {
		decision = filter.DecisionProxy
	}
	if decision == filter.DecisionUnknown {
		decision = filter.UnlistedDecision(s.cfg.Intelligent)
	}

	var outgoing string
	if decision != filter.DecisionProxy {
		var err error
		outgoing, err = s.effectiveLocalIP(conn.LocalAddr().String(), targetAddr, policy)
		if err != nil {
			return nil, err
		}
		if decision == filter.DecisionUnknown {
			decision = s.reachability.DecideContext(ctx, targetAddr, outgoing, s.resolver)
		}
	}
	if decision == filter.DecisionProxy {
		return s.dialViaParent(ctx, targetAddr, conn.RemoteAddr().String(), conn.LocalAddr().String(), policy, bound)
	}
	return s.loopGuard.DialDirectTCPWithAliasCallback(ctx, s.resolver, conn.LocalAddr().String(), targetAddr, outgoing, s.cfg.Timeout, beforeAliasFallback)
}

func (s *Service) handleConnect(ctx context.Context, conn net.Conn, targetAddr, user string, policy auth.Result) {
	var bound net.Addr
	acknowledged := false
	var beforeAliasFallback func() error
	if _, plainTCP := conn.(*net.TCPConn); plainTCP {
		beforeAliasFallback = func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := conn.SetWriteDeadline(time.Now().Add(s.handshakeTimeout())); err != nil {
				return err
			}
			// A partial reply must not be followed by another SOCKS status.
			acknowledged = true
			return sendReply(conn, repSuccess, nil)
		}
	}
	target, err := utils.DialForProxyReply(conn, s.cfg.Timeout, func() (net.Conn, error) {
		return s.dialConnect(ctx, conn, targetAddr, policy, &bound, beforeAliasFallback)
	})
	if err != nil {
		utils.Warn("socks5 connect %s: %v", targetAddr, err)
		if acknowledged {
			return
		}
		reply := byte(repHostUnreach)
		// v15.2 acknowledges this direct alias miss on plain TCP, then closes.
		if _, plainTCP := conn.(*net.TCPConn); plainTCP && ctx.Err() == nil && errors.Is(err, utils.ErrUnresolvedDNSAlias) {
			reply = repSuccess
		}
		_ = sendReply(conn, reply, nil)
		return
	}
	defer target.Close()
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(user, conn.RemoteAddr().String(), policy, s.userLimit, s.ipLimit)
		defer release()
	}

	if bound == nil {
		bound = target.LocalAddr()
	}
	if !acknowledged {
		if err := sendReply(conn, repSuccess, bound); err != nil {
			return
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	utils.Debug("socks5 relay: %s <-> %s", conn.RemoteAddr(), targetAddr)
	totalLimiter, releaseTotal := s.acquireTotalLimiter(user, conn.RemoteAddr().String(), conn.LocalAddr().String(), policy)
	defer releaseTotal()
	traffic := utils.NewTrafficCounter(utils.TrafficReport{
		URL:           s.cfg.TrafficURL,
		Service:       "socks",
		Username:      user,
		ClientAddr:    conn.RemoteAddr().String(),
		ServerAddr:    conn.LocalAddr().String(),
		TargetAddr:    targetAddr,
		OutLocalAddr:  utils.ConnAddr(target, true),
		OutRemoteAddr: utils.ConnAddr(target, false),
		Upstream:      utils.ConnUpstream(target),
		ProxyURL:      s.cfg.AuthProxy,
	}, s.cfg.TrafficMode, s.cfg.TrafficInterval, s.cfg.FastGlobal)
	up, down := utils.RelayContext(ctx, conn, target, s.effectiveRateLimit(policy), totalLimiter, totalLimiter, traffic.Add)
	traffic.Finish(up + down)
}

func (s *Service) handleUDPAssoc(ctx context.Context, conn net.Conn, expectedUDPAddr, user string, policy auth.Result) {
	relay := s.fixedUDP
	if relay == nil {
		var err error
		relay, err = socksudp.ListenForControl(conn.LocalAddr(), s.cfg.UDPCompat)
		if err != nil {
			sendReply(conn, repFail, nil)
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := relay.Serve(ctx); err != nil && ctx.Err() == nil {
				utils.Warn("socks5 UDP relay: %v", err)
			}
		}()
		defer func() {
			_ = relay.Close()
			<-done
		}()
	}
	clientAddr, listenerAddr := conn.RemoteAddr().String(), conn.LocalAddr().String()
	total, releaseTotal := s.acquireTotalLimiter(user, clientAddr, listenerAddr, policy)
	defer releaseTotal()
	directCache := newDirectUDPCache()
	defer directCache.Close()
	forward := socksudp.ExchangeFunc(func(ctx context.Context, target string, payload []byte) (string, []byte, error) {
		return s.exchangeUDPDatagram(ctx, target, payload, clientAddr, listenerAddr, policy, total, directCache)
	}).WithTotalRate(total)
	id, endpoint := relay.Associate(conn, expectedUDPAddr, func(exchangeCtx context.Context, target string, payload []byte) (string, []byte, error) {
		if !s.access.Allow(target) {
			return "", nil, fmt.Errorf("UDP target not allowed")
		}
		return forward(exchangeCtx, target, payload)
	}, socksudp.Traffic{URL: s.cfg.TrafficURL, ProxyURL: s.cfg.AuthProxy, Service: "socks", Username: user,
		Mode: s.cfg.TrafficMode, Interval: s.cfg.TrafficInterval, FastGlobal: s.cfg.FastGlobal})
	if id == 0 {
		sendReply(conn, repFail, nil)
		return
	}
	if s.authn != nil {
		release := auth.TrackEstablishedTCP(user, clientAddr, policy, s.userLimit, s.ipLimit)
		defer release()
	}
	defer relay.Unregister(id)

	if err := sendReply(conn, repSuccess, endpoint); err != nil {
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	relay.WaitControl(ctx, conn, id, s.cfg.UDPIdle)
}

func (s *Service) exchangeUDPDatagram(ctx context.Context, target string, payload []byte, clientAddr, listenerAddr string, policy auth.Result, total *utils.ByteRateLimiter, directCache *directUDPCache) (string, []byte, error) {
	decision := s.udpRouteDecision(ctx, target, policy)
	if decision == filter.DecisionProxy {
		return s.exchangeUDPViaParent(ctx, target, payload, clientAddr, listenerAddr, policy, nil)
	}

	sent, resp, err := s.exchangeUDPDirectCached(ctx, target, payload, listenerAddr, policy, directCache)
	if err == nil {
		return target, resp, nil
	}
	if decision == filter.DecisionDirect {
		return "", nil, err
	}
	if !sent {
		total = nil // The original upload allowance still covers the parent write.
	}
	return s.exchangeUDPViaParent(ctx, target, payload, clientAddr, listenerAddr, policy, total)
}

func (s *Service) udpRouteDecision(ctx context.Context, target string, policy auth.Result) filter.Decision {
	if s.cfg.Always || policy.Upstream != "" {
		return filter.DecisionProxy
	}
	decision := s.domFilt.Decide(target)
	if decision == filter.DecisionUnknown && s.geoSiteList != nil && s.geoSiteList.Match(target) {
		decision = filter.DecisionProxy
	}
	if decision == filter.DecisionUnknown && s.geoIPReader != nil && s.cfg.GeoCountry != "" {
		geoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		cc, _ := s.geoIPReader.LookupCountryWithResolver(geoCtx, s.resolver, target)
		cancel()
		if strings.EqualFold(cc, s.cfg.GeoCountry) {
			decision = filter.DecisionProxy
		}
	}
	if s.balancer == nil {
		return filter.DecisionDirect
	}
	if decision == filter.DecisionUnknown {
		return filter.UnlistedDecision(s.cfg.Intelligent)
	}
	return decision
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

const maxDirectUDPPerAssoc = 8

type directUDPCache struct {
	mu     sync.Mutex
	closed bool
	conns  map[string][]net.Conn
	total  int
}

func newDirectUDPCache() *directUDPCache {
	return &directUDPCache{conns: make(map[string][]net.Conn)}
}

func (c *directUDPCache) Acquire(key string) net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	bucket := c.conns[key]
	if len(bucket) == 0 {
		return nil
	}
	conn := bucket[len(bucket)-1]
	bucket[len(bucket)-1] = nil
	bucket = bucket[:len(bucket)-1]
	c.total--
	if len(bucket) == 0 {
		delete(c.conns, key)
	} else {
		c.conns[key] = bucket
	}
	return conn
}

func (c *directUDPCache) Release(key string, conn net.Conn) {
	if conn == nil {
		return
	}
	c.mu.Lock()
	if c.closed || c.total >= maxDirectUDPPerAssoc {
		c.mu.Unlock()
		_ = conn.Close()
		return
	}
	c.conns[key] = append(c.conns[key], conn)
	c.total++
	c.mu.Unlock()
}

func (c *directUDPCache) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	conns := c.conns
	c.conns = nil
	c.total = 0
	c.mu.Unlock()
	for _, bucket := range conns {
		for _, conn := range bucket {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}
}

func isLiteralIPTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}

func (s *Service) doDirectUDPExchange(ctx context.Context, conn net.Conn, payload []byte, cacheable bool) (sent bool, reply []byte, reusable bool, err error) {
	if cacheable {
		interrupted := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
			close(interrupted)
		})
		stopped := false
		waitStop := func() {
			if !stopped {
				stopped = true
				if !stop() {
					<-interrupted
				}
			}
		}
		defer waitStop()
		if err := conn.SetDeadline(time.Now().Add(s.udpTimeout())); err != nil {
			return false, nil, false, err
		}
		socksudp.TrackOutbound(ctx, conn, "")
		if err := ctx.Err(); err != nil {
			return false, nil, false, err
		}
		if err := writeUDPDatagram(conn, payload); err != nil {
			return false, nil, false, err
		}
		socksudp.CountUpload(ctx, len(payload))
		bufPtr := udpDirectBufPool.Get().(*[]byte)
		defer udpDirectBufPool.Put(bufPtr)
		buf := *bufPtr
		n, err := conn.Read(buf)
		waitStop()
		if err != nil {
			return true, nil, false, err
		}
		return true, append([]byte(nil), buf[:n]...), ctx.Err() == nil, nil
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(s.udpTimeout())); err != nil {
		return false, nil, false, err
	}
	socksudp.TrackOutbound(ctx, conn, "")
	if err := ctx.Err(); err != nil {
		return false, nil, false, err
	}
	if err := writeUDPDatagram(conn, payload); err != nil {
		return false, nil, false, err
	}
	socksudp.CountUpload(ctx, len(payload))
	bufPtr := udpDirectBufPool.Get().(*[]byte)
	defer udpDirectBufPool.Put(bufPtr)
	buf := *bufPtr
	n, err := conn.Read(buf)
	if err != nil {
		return true, nil, false, err
	}
	return true, append([]byte(nil), buf[:n]...), false, nil
}

func (s *Service) exchangeUDPDirect(ctx context.Context, target string, payload []byte, listenerAddr string, policy auth.Result) (sent bool, reply []byte, err error) {
	return s.exchangeUDPDirectCached(ctx, target, payload, listenerAddr, policy, nil)
}

func (s *Service) exchangeUDPDirectCached(ctx context.Context, target string, payload []byte, listenerAddr string, policy auth.Result, cache *directUDPCache) (sent bool, reply []byte, err error) {
	source, err := s.effectiveLocalIP(listenerAddr, cmp.Or(s.cfg.Jumper, target), policy)
	if err != nil {
		return false, nil, err
	}
	cacheKey := ""
	if cache != nil && s.cfg.Jumper == "" && isLiteralIPTarget(target) {
		cacheKey = source + "|" + target
	}
	var conn net.Conn
	fromCache := false
	if cacheKey != "" {
		conn = cache.Acquire(cacheKey)
		fromCache = conn != nil
	}
	if conn == nil {
		conn, err = s.udpRoute.Dial(ctx, target, source, s.udpTimeout())
		if err != nil {
			return false, nil, err
		}
	}
	sent, reply, reusable, err := s.doDirectUDPExchange(ctx, conn, payload, cacheKey != "")
	if reusable && cacheKey != "" {
		cache.Release(cacheKey, conn)
		return sent, reply, nil
	}
	_ = conn.Close()
	if err != nil && !sent && fromCache && ctx.Err() == nil {
		conn, err = s.udpRoute.Dial(ctx, target, source, s.udpTimeout())
		if err != nil {
			return false, nil, err
		}
		sent, reply, reusable, err = s.doDirectUDPExchange(ctx, conn, payload, cacheKey != "")
		if reusable && cacheKey != "" {
			cache.Release(cacheKey, conn)
			return sent, reply, nil
		}
		_ = conn.Close()
	}
	return sent, reply, err
}

func (s *Service) exchangeUDPViaParent(ctx context.Context, target string, payload []byte, clientAddr, listenerAddr string, policy auth.Result, retryBudget *utils.ByteRateLimiter) (string, []byte, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	endpoint, release, err := s.selectUDPParent(clientAddr, target, policy)
	if err != nil {
		return "", nil, err
	}
	defer release()
	source, err := s.effectiveLocalIP(listenerAddr, cmp.Or(s.cfg.Jumper, endpoint.Addr), auth.Result{})
	if err != nil {
		return "", nil, err
	}
	parent, _, _ := strings.Cut(endpoint.Addr, "/")
	upstream := "socks5://" + parent
	if s.udpAssocCache == nil {
		assoc, err := s.openParentUDPAssociation(ctx, endpoint, source)
		if err != nil {
			return "", nil, err
		}
		defer assoc.Close()
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		return assoc.ExchangeRetry(ctx, target, payload, s.udpTimeout(), upstream, retryBudget)
	}
	key := socksudp.FormatAssociationCacheKey(endpoint, s.cfg.ParentType, endpoint.User, endpoint.Pass, source, s.cfg.UDPKeyRule, clientAddr, listenerAddr)
	assoc := s.udpAssocCache.Acquire(key)
	fromCache := assoc != nil
	if assoc == nil {
		assoc, err = s.openParentUDPAssociation(ctx, endpoint, source)
		if err != nil {
			return "", nil, err
		}
	}
	from, reply, reusable, err := assoc.ExchangeCached(ctx, target, payload, s.udpTimeout(), upstream, retryBudget)
	if reusable {
		s.udpAssocCache.Release(key, assoc)
		return from, reply, nil
	}
	_ = assoc.Close()
	if err != nil && fromCache && errors.Is(err, socksudp.ErrStaleAssociation) && ctx.Err() == nil {
		assoc, err = s.openParentUDPAssociation(ctx, endpoint, source)
		if err != nil {
			return "", nil, err
		}
		from, reply, reusable, err = assoc.ExchangeCached(ctx, target, payload, s.udpTimeout(), upstream, retryBudget)
		if reusable {
			s.udpAssocCache.Release(key, assoc)
			return from, reply, nil
		}
		_ = assoc.Close()
	}
	return from, reply, err
}

func (s *Service) selectUDPParent(clientAddr, target string, policy auth.Result) (utils.UpstreamEndpoint, func(), error) {
	release := func() {}
	upAddr, up, err := s.balancer.SelectParent(policy.Upstream, clientAddr, target)
	if err != nil {
		return utils.UpstreamEndpoint{}, release, err
	}
	if up != nil {
		up.AddConn(1)
		release = func() { up.AddConn(-1) }
	}
	endpoint, err := utils.ParseUpstreamEndpoint(upAddr, "socks")
	if err != nil {
		release()
		return utils.UpstreamEndpoint{}, func() {}, err
	}
	if endpoint.IsLuminati() {
		release()
		return utils.UpstreamEndpoint{}, func() {}, errors.New("SOCKS5 upstream luminati mode is unsupported; use a standard SOCKS5 upstream")
	}
	if endpoint.Proto != "socks" {
		release()
		return utils.UpstreamEndpoint{}, func() {}, fmt.Errorf("udp parent requires SOCKS upstream, got %s", endpoint.Proto)
	}
	if endpoint.User == "" && endpoint.Pass == "" {
		endpoint.User, endpoint.Pass = parseParentAuth(s.cfg.ParentAuth)
	}
	return endpoint, release, nil
}

func (s *Service) parentTransport() transport.Options {
	return transport.Options{
		Type: s.cfg.ParentType, WSCipher: s.cfg.ParentWS,
		TCPSCipher: s.cfg.ParentTCPS,
		CertFile:   s.cfg.CertFile, KeyFile: s.cfg.KeyFile, CertBytes: s.cfg.CertBytes, KeyBytes: s.cfg.KeyBytes, CABytes: s.cfg.CABytes,
		TLSSingle:  s.cfg.ParentTLSSingle,
		EncryptKey: s.cfg.ParentEncryptKey, Compress: s.cfg.ParentCompress,
		KCPKey: s.cfg.KCPKey, KCPConfig: s.cfg.KCPConfig, KCPSessions: &s.kcpSessions,
		SSHUser: s.cfg.SSHUser, SSHPass: s.cfg.SSHPass, SSHKey: s.cfg.SSHKey,
		SSHKeyPassphrase: s.cfg.SSHKeyPassphrase,
		SSHKnownHosts:    s.cfg.SSHKnownHosts,
		SSHHostKeySHA256: s.cfg.SSHHostKeySHA256,
		Timeout:          s.cfg.Timeout, Jumper: s.cfg.Jumper, Resolver: s.resolver,
	}
}

func (s *Service) openParentUDPAssociation(ctx context.Context, endpoint utils.UpstreamEndpoint, source string) (*socksudp.Association, error) {
	opts := s.parentTransport().WithUpstream(endpoint)
	opts.LocalIP = source
	opts.SSHHost, opts.SSHPort = upstreamHost(endpoint.Addr), upstreamPort(endpoint.Addr)
	dialer, err := transport.NewDialer(opts)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := dialer.Dial(ctx, endpoint.DialAddress(opts.Type))
	if err != nil {
		return nil, err
	}
	parent, _, _ := strings.Cut(endpoint.Addr, "/")
	return s.udpRoute.Associate(ctx, conn, parent, endpoint.User, endpoint.Pass, source, normalizeTimeout(opts.Timeout))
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

func (s *Service) dialViaParent(ctx context.Context, target, clientAddr, listenerAddr string, policy auth.Result, bound *net.Addr) (net.Conn, error) {
	upAddr, up, err := s.balancer.SelectParent(policy.Upstream, clientAddr, target)
	if err != nil {
		return nil, err
	}
	endpoint, err := utils.ParseUpstreamEndpoint(upAddr, "socks")
	if err != nil {
		return nil, err
	}
	if endpoint.IsLuminati() {
		return nil, errors.New("SOCKS5 upstream luminati mode is unsupported; use a standard SOCKS5 upstream")
	}
	if endpoint.Proto != "socks" {
		return nil, fmt.Errorf("socks service requires SOCKS upstream, got %s", endpoint.Proto)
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
		destination = target
	}
	conn, err := up.Dial(ctx, pOpts, destination)
	if err != nil {
		return nil, err
	}
	conn = up.Track(conn)
	if parentType == "ssh" {
		return utils.WithUpstream(conn, upAddr), nil
	}
	if err := conn.SetDeadline(time.Now().Add(normalizeTimeout(timeout))); err != nil {
		conn.Close()
		return nil, err
	}
	// Upstream is SOCKS5: do SOCKS5 handshake with optional auth
	pUser, pPass := endpoint.User, endpoint.Pass
	if pUser == "" && pPass == "" {
		pUser, pPass = parseParentAuth(s.cfg.ParentAuth)
	}
	parentBound, err := socks5ConnectAuth(conn, target, pUser, pPass)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	*bound = parentBound
	return utils.WithUpstream(conn, upAddr), nil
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

// socks5Connect performs a SOCKS5 CONNECT handshake to the upstream (no auth).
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

func hasMethod(methods []byte, method byte) bool {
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
			return append([]byte{atypIPv4}, ip4...), nil
		}
		return append([]byte{atypIPv6}, ip.To16()...), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid target host length %d", len(host))
	}
	address := []byte{atypDomain, byte(len(host))}
	return append(address, host...), nil
}

func readAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case atypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case atypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return "", err
		}
		if lenBuf[0] == 0 {
			return "", fmt.Errorf("empty socks5 domain")
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", err
		}
		return string(domain), nil
	default:
		return "", fmt.Errorf("unknown atyp: %d", atyp)
	}
}

func sendReply(conn net.Conn, rep byte, bndAddr net.Addr) error {
	return wire.WriteReply(conn, rep, bndAddr)
}

func splitUDPDatagram(data []byte) (string, []byte, error) {
	return socksudp.SplitDatagram(data)
}

func buildUDPHeaderTarget(target string) ([]byte, error) {
	return socksudp.BuildHeader(target)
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
