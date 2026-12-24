// Package tunnel implements NAT traversal using stream multiplexing (smux).
// bridge: rendezvous point; server: exposes remote ports; client: connects from behind NAT.
package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtaci/smux"
	"goproxy/filter"
	"goproxy/p2p"
	"goproxy/transport"
	"goproxy/utils"
)

const defaultTunnelTCPSPassword = "snail007's_goproxy"

func defaultTunnelTCPS(cfg utils.StreamCipherConfig) utils.StreamCipherConfig {
	if cfg.Password == "" {
		cfg.Password = defaultTunnelTCPSPassword
	}
	return cfg
}

// BridgeConfig configures the bridge service.
type BridgeConfig struct {
	LocalTLSSingle bool
	LocalWS        utils.WSCipherConfig
	LocalTCPS      utils.StreamCipherConfig
	ListenAddr     string
	LocalType      string
	CertFile       string
	KeyFile        string
	CertBytes      []byte
	KeyBytes       []byte
	CABytes        []byte
	EncryptKey     string
	Compress       bool
	KCPKey         string
	KCPConfig      *transport.KCPConfig
	Timeout        time.Duration
	IPAllowFile    string
	IPDenyFile     string
	ClientKeys     []string
	P2P            bool
	P2PPort        string
}

// Bridge accepts connections from both server and client, pairing them by key.
type Bridge struct {
	cfg     BridgeConfig
	ipFilt  *filter.IPFilter
	mu      sync.Mutex
	clients map[string]map[int]*smux.Session
	changed chan struct{}
	keys    map[string]struct{}
	cancel  context.CancelFunc
	ln      net.Listener
	done    chan struct{}
}

func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, fmt.Errorf("bridge listen address is required")
	}
	keys, err := utils.ParseKeySet(cfg.ClientKeys)
	if err != nil {
		return nil, err
	}
	return &Bridge{
		cfg:     cfg,
		ipFilt:  filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile),
		clients: make(map[string]map[int]*smux.Session),
		changed: make(chan struct{}),
		keys:    keys,
	}, nil
}

func (b *Bridge) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		return fmt.Errorf("bridge is already running")
	}

	lOpts := transport.Options{
		TLSSingle:  b.cfg.LocalTLSSingle,
		Type:       b.cfg.LocalType,
		WSCipher:   b.cfg.LocalWS,
		TCPSCipher: defaultTunnelTCPS(b.cfg.LocalTCPS),
		CertFile:   b.cfg.CertFile,
		KeyFile:    b.cfg.KeyFile,
		CertBytes:  b.cfg.CertBytes,
		KeyBytes:   b.cfg.KeyBytes,
		CABytes:    b.cfg.CABytes,
		EncryptKey: b.cfg.EncryptKey,
		KCPKey:     b.cfg.KCPKey,
		KCPConfig:  b.cfg.KCPConfig,
		Timeout:    b.cfg.Timeout,
	}
	var discovery net.PacketConn
	var ln net.Listener
	var err error
	for attempt := 0; ; attempt++ {
		ln, err = b.listenTransport(ctx, lOpts)
		if err != nil {
			return fmt.Errorf("bridge listen %s: %w", b.cfg.ListenAddr, err)
		}
		if !b.cfg.P2P {
			break
		}
		addr, addrErr := discoveryAddress(ln.Addr().String(), b.cfg.P2PPort)
		if addrErr != nil {
			_ = ln.Close()
			return fmt.Errorf("bridge P2P discovery: %w", addrErr)
		}
		if ln.Addr().Network() == "udp" && addr == ln.Addr().String() {
			break
		}
		discovery, err = (&net.ListenConfig{}).ListenPacket(ctx, "udp", addr)
		if err == nil {
			break
		}
		_ = ln.Close()
		discovery = nil
		if b.cfg.P2PPort == "" && ephemeralListenPort(b.cfg.ListenAddr) && errors.Is(err, syscall.EADDRINUSE) && attempt < 15 {
			continue
		}
		return fmt.Errorf("bridge P2P discovery: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	b.ln = ln
	b.cancel = cancel
	b.done = make(chan struct{})
	utils.Info("tunnel bridge listening on %s", ln.Addr())
	go b.acceptLoop(ctx, cancel, ln, discovery)
	return nil
}

func ephemeralListenPort(address string) bool {
	_, port, err := net.SplitHostPort(address)
	return err == nil && (port == "" || port == "0")
}

func (b *Bridge) Stop() {
	b.mu.Lock()
	cancel, done := b.cancel, b.done
	b.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (b *Bridge) acceptLoop(ctx context.Context, cancel context.CancelFunc, ln net.Listener, discovery net.PacketConn) {
	var workers sync.WaitGroup
	closeListeners := sync.OnceFunc(func() {
		_ = ln.Close()
		if discovery != nil {
			_ = discovery.Close()
		}
	})
	stop := context.AfterFunc(ctx, closeListeners)
	if discovery != nil {
		workers.Go(func() { b.serveDiscovery(discovery) })
	}
	defer func() {
		stop()
		cancel()
		closeListeners()
		workers.Wait()
		b.mu.Lock()
		close(b.done)
		b.cancel, b.ln, b.done = nil, nil, nil
		b.mu.Unlock()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				utils.Warn("bridge accept: %v", err)
			}
			return
		}
		if !b.ipFilt.Allow(conn.RemoteAddr().String()) {
			conn.Close()
			continue
		}
		workers.Go(func() { b.handleConn(ctx, conn) })
	}
}

func (b *Bridge) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	timeout := b.cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	reg, err := readRegistration(conn)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if b.keys != nil {
		if _, ok := b.keys[reg.key]; !ok {
			return
		}
	}
	if reg.role == clientRole {
		sess, err := smux.Client(conn, smux.DefaultConfig())
		if err == nil {
			defer sess.Close()
			b.registerClient(ctx, reg, sess)
		}
		return
	}
	sess, err := smux.Server(conn, smux.DefaultConfig())
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	var streams sync.WaitGroup
	var headers textproto.Pipeline
	defer func() {
		cancel()
		_ = sess.Close()
		streams.Wait()
	}()
	for {
		incoming, err := sess.AcceptStream()
		if err != nil {
			return
		}
		order := headers.Next()
		streams.Go(func() { b.relayStream(ctx, reg, incoming, timeout, &headers, order, &streams) })
	}
}

func (b *Bridge) registerClient(ctx context.Context, reg registration, sess *smux.Session) {
	b.mu.Lock()
	if ctx.Err() != nil {
		b.mu.Unlock()
		return
	}
	group := b.clients[reg.key]
	if group == nil {
		group = make(map[int]*smux.Session)
		b.clients[reg.key] = group
	}
	previous := group[reg.worker]
	group[reg.worker] = sess
	close(b.changed)
	b.changed = make(chan struct{})
	b.mu.Unlock()
	if previous != nil {
		_ = previous.Close()
	}
	watchOutboundSession(ctx, sess)
	b.mu.Lock()
	if group[reg.worker] == sess {
		delete(group, reg.worker)
		if len(group) == 0 {
			delete(b.clients, reg.key)
		}
	}
	b.mu.Unlock()
}

func (b *Bridge) relayStream(ctx context.Context, reg registration, incoming *smux.Stream, timeout time.Duration, headers *textproto.Pipeline, order uint, streams *sync.WaitGroup) {
	defer incoming.Close()
	var prefix bytes.Buffer
	// The registration identifies the mapping for this entire session.
	// Validate before opening a client stream and forward the original bytes.
	var h streamHeader
	err := incoming.SetReadDeadline(time.Now().Add(timeout))
	if err == nil {
		h, err = readStreamHeader(io.TeeReader(incoming, &prefix))
	}
	direct := h.protocol == "p2t" || h.protocol == "p2u"
	ordered := b.cfg.P2P && direct && err == nil && h.serverID == reg.serverID
	if ordered {
		headers.StartRequest(order)
		defer func() {
			if ordered {
				headers.EndRequest(order)
			}
		}()
	} else if b.cfg.P2P {
		streams.Go(func() { headers.StartRequest(order); headers.EndRequest(order) })
	}
	if err != nil || h.serverID != reg.serverID || direct && !b.cfg.P2P {
		return
	}
	if err := incoming.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	setup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		b.mu.Lock()
		changed := b.changed
		var selected *smux.Session
		for _, candidate := range b.clients[reg.key] {
			if !candidate.IsClosed() && (selected == nil || candidate.NumStreams() < selected.NumStreams()) {
				selected = candidate
			}
		}
		b.mu.Unlock()
		if selected != nil {
			outgoing, err := openMuxStream(setup, selected, streams)
			if err == nil {
				defer outgoing.Close()
				deadline, _ := setup.Deadline()
				if outgoing.SetWriteDeadline(deadline) != nil || utils.WriteFull(outgoing, prefix.Bytes()) != nil {
					return
				}
				if err := outgoing.SetWriteDeadline(time.Time{}); err != nil {
					return
				}
				if ordered {
					headers.EndRequest(order)
					ordered = false
				}
				cancel()
				utils.RelayContext(ctx, incoming, outgoing, 0, nil, nil, nil)
				return
			}
			if setup.Err() != nil {
				return
			}
			_ = selected.Close()
			continue
		}
		select {
		case <-changed:
		case <-setup.Done():
			return
		}
	}
}

// ─── SERVER ──────────────────────────────────────────────────────────────────

// ServerConfig configures the server (exposes ports on the public side).
type ServerConfig struct {
	ParentWS     utils.WSCipherConfig
	ParentTCPS   utils.StreamCipherConfig
	BridgeAddr   string
	ParentType   string
	CertFile     string
	KeyFile      string
	CertBytes    []byte
	KeyBytes     []byte
	CABytes      []byte
	EncryptKey   string
	Compress     bool
	KCPKey       string
	KCPConfig    *transport.KCPConfig
	Timeout      time.Duration
	Jumper       string
	Key          string // identifies which client to connect to
	ServerID     string
	SessionCount int
	Rules        []string // "listenAddr@targetHost:port"
	HTTPHosts    []string
	DefaultUDP   bool
	P2P          bool
	P2PPort      string
	P2PKeyFile   string
	P2PRetry     int
	P2POnly      bool
	IPAllowFile  string
	IPDenyFile   string
}

type Server struct {
	cfg          ServerConfig
	ipFilt       *filter.IPFilter
	httpHosts    map[string]string
	direct       directConfig
	peers        *directPeers
	autoServerID bool
	nativeRoutes map[directPeerKey]*bridgePool
	mu           sync.Mutex
	cancel       context.CancelFunc
	done         chan struct{}
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.BridgeAddr) == "" {
		return nil, fmt.Errorf("server bridge address is required")
	}
	cfg.BridgeAddr = utils.TunnelBridgeAddress(cfg.BridgeAddr)
	if len(cfg.Rules) == 0 {
		return nil, fmt.Errorf("server requires at least one route")
	}
	if cfg.P2PRetry < 0 {
		return nil, fmt.Errorf("P2P retry count must be nonnegative")
	}
	autoID := cfg.ServerID == ""
	if autoID {
		id, err := newTunnelID()
		if err != nil {
			return nil, err
		}
		cfg.ServerID = id
	} else if len(cfg.ServerID) > maxFieldBytes {
		return nil, fmt.Errorf("server ID exceeds %d bytes", maxFieldBytes)
	}
	server := &Server{
		cfg:          cfg,
		autoServerID: autoID,
		ipFilt:       filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile),
		httpHosts:    parseHTTPHostRules(cfg.HTTPHosts),
	}
	routes, err := server.parseRoutes()
	if err != nil {
		return nil, err
	}
	for _, route := range routes {
		if server.p2pEnabled(route) {
			server.direct, err = newDirectConfig(cfg.BridgeAddr, cfg.P2PPort, cfg.ParentType, cfg.KCPKey, cfg.P2PKeyFile)
			if err != nil {
				return nil, err
			}
			break
		}
	}
	return server, nil
}

func (s *Server) Start(parent context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		return fmt.Errorf("tunnel server already started")
	}
	routes, err := s.parseRoutes()
	if err != nil {
		return err
	}
	var sessions transport.KCPSessionPool
	dialer, err := s.bridgeDialer(&sessions)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	var listeners []io.Closer
	var launch []func()
	var workers sync.WaitGroup
	closeResources := func() {
		cancel()
		for _, listener := range listeners {
			_ = listener.Close()
		}
		sessions.Close()
	}
	groups := make(map[string]*bridgePool)
	nativeRoutes := make(map[directPeerKey]*bridgePool)
	newPool := func(key, serverID string, count int) *bridgePool {
		return &bridgePool{
			slots: make([]bridgeSlot, count), key: key, serverID: serverID,
			dialer: dialer, server: s, workers: &workers, lifetime: ctx,
		}
	}
	var listen net.ListenConfig
	for _, route := range routes {
		pool := groups[route.ClientKey]
		if pool == nil {
			pool = newPool(route.ClientKey, s.cfg.ServerID, max(1, s.cfg.SessionCount))
			groups[route.ClientKey] = pool
		}
		if s.autoServerID && len(routes) > 1 && s.p2pEnabled(route) {
			key := directPeerKey{peer: route.ClientKey, target: directTarget(route.UDP, route.TargetAddr)}
			if nativeRoutes[key] == nil {
				id, err := newTunnelID()
				if err != nil {
					closeResources()
					return err
				}
				// No socket is opened until a native handoff needs isolation.
				nativeRoutes[key] = newPool(route.ClientKey, id, 1)
			}
		}
		if route.UDP {
			packet, err := listen.ListenPacket(ctx, "udp", route.ListenAddr)
			if err != nil {
				closeResources()
				return fmt.Errorf("tunnel UDP listen %s: %w", route.ListenAddr, err)
			}
			listeners = append(listeners, packet)
			launch = append(launch, func() { s.serveUDPRule(ctx, pool, route, packet) })
			continue
		}
		listener, err := listen.Listen(ctx, "tcp", route.ListenAddr)
		if err != nil {
			closeResources()
			return fmt.Errorf("tunnel TCP listen %s: %w", route.ListenAddr, err)
		}
		listeners = append(listeners, listener)
		launch = append(launch, func() { s.serveRule(ctx, pool, route, listener) })
	}
	s.peers = &directPeers{ctx: ctx}
	s.nativeRoutes = nativeRoutes
	s.cancel, s.done = cancel, make(chan struct{})
	for _, serve := range launch {
		workers.Go(func() {
			defer cancel()
			serve()
		})
	}
	go func() {
		<-ctx.Done()
		closeResources()
		workers.Wait()
		s.peers.workers.Wait()
		s.mu.Lock()
		close(s.done)
		s.cancel, s.done = nil, nil
		s.mu.Unlock()
	}()
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (s *Server) parseRoutes() ([]utils.TunnelRoute, error) {
	var routes []utils.TunnelRoute
	for _, raw := range s.cfg.Rules {
		route, err := utils.ParseTunnelRoute(raw, s.cfg.Key, s.cfg.DefaultUDP)
		if err != nil {
			return nil, err
		}
		if route.P2P || s.cfg.P2P {
			utils.Info("tunnel route %s will try P2P and fall back to bridge relay if needed", raw)
		}
		routes = append(routes, route)
	}
	return routes, nil
}

func (s *Server) bridgeDialer(sessions *transport.KCPSessionPool) (transport.Dialer, error) {
	return transport.NewDialer(transport.Options{
		KCPSessions: sessions,
		Type:        s.cfg.ParentType,
		WSCipher:    s.cfg.ParentWS,
		TCPSCipher:  defaultTunnelTCPS(s.cfg.ParentTCPS),
		CertFile:    s.cfg.CertFile,
		KeyFile:     s.cfg.KeyFile,
		CertBytes:   s.cfg.CertBytes,
		KeyBytes:    s.cfg.KeyBytes,
		CABytes:     s.cfg.CABytes,
		EncryptKey:  s.cfg.EncryptKey,
		KCPKey:      s.cfg.KCPKey,
		KCPConfig:   s.cfg.KCPConfig,
		Timeout:     s.cfg.Timeout,
		Jumper:      s.cfg.Jumper,
	})
}

type bridgeSlot struct {
	mu      sync.Mutex
	session *smux.Session
}

type nativeMapping struct {
	pool *bridgePool
	stop context.CancelFunc // nil for the original registration shared with relay
}

type bridgePool struct {
	directMapping atomic.Pointer[nativeMapping] // most recent automatic mapping selected for direct discovery

	next     atomic.Uint64
	slots    []bridgeSlot
	key      string
	serverID string
	dialer   transport.Dialer
	server   *Server
	workers  *sync.WaitGroup
	lifetime context.Context
}

// A recovery registration belongs only to direct discovery for this peer slot.
// The original pool continues to carry ordinary relay traffic.
func (pool *bridgePool) replaceNativeMapping() (*nativeMapping, error) {
	id, err := newTunnelID()
	if err != nil {
		return nil, err
	}
	lifetime, stop := context.WithCancel(pool.lifetime)
	replacement := &bridgePool{
		slots: make([]bridgeSlot, 1), key: pool.key, serverID: id,
		dialer: pool.dialer, server: pool.server, workers: pool.workers, lifetime: lifetime,
	}
	mapping := &nativeMapping{pool: replacement, stop: stop}
	if old := pool.directMapping.Swap(mapping); old != nil && old.stop != nil {
		old.stop()
	}
	return mapping, nil
}

// A registration that only opens streams still needs to observe remote EOF.
// smux reports it to AcceptStream before the keepalive closes CloseChan.
func watchOutboundSession(ctx context.Context, sess *smux.Session) {
	closeSession := sync.OnceFunc(func() { _ = sess.Close() })
	stop := context.AfterFunc(ctx, closeSession)
	defer func() { stop(); closeSession() }()
	for {
		unexpected, err := sess.AcceptStream()
		if err != nil {
			return
		}
		_ = unexpected.Close()
	}
}

func (pool *bridgePool) open(ctx context.Context) (*smux.Stream, error) {
	stream, _, err := pool.openRegistered(ctx)
	return stream, err
}

// smux OpenStream also reports session read/write failures before CloseChan
// closes. Its local SYN timeout and stream-ID exhaustion do not prove EOF.
func terminalMuxOpenError(err error) bool {
	return err != nil && !errors.Is(err, smux.ErrTimeout) && !errors.Is(err, smux.ErrGoAway)
}

func (pool *bridgePool) openRegistered(ctx context.Context) (*smux.Stream, *smux.Session, error) {
	slot := &pool.slots[(pool.next.Add(1)-1)%uint64(len(pool.slots))]
	for attempt := 0; ; attempt++ {
		sess, reused, err := pool.session(ctx, slot)
		if err != nil {
			return nil, nil, err
		}
		stream, err := openMuxStream(ctx, sess, pool.workers)
		if err == nil {
			return stream, sess, nil
		}
		if ctx.Err() != nil || !terminalMuxOpenError(err) {
			return nil, nil, err
		}
		// A terminal read can race the registration's EOF watcher. At this
		// point no destination header or application payload has been sent.
		_ = sess.Close()
		if !reused || attempt != 0 {
			return nil, nil, err
		}
	}
}

func (pool *bridgePool) session(ctx context.Context, slot *bridgeSlot) (*smux.Session, bool, error) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if slot.session != nil && !slot.session.IsClosed() {
		return slot.session, true, nil
	}
	conn, err := pool.dialer.Dial(ctx, pool.server.cfg.BridgeAddr)
	if err != nil {
		return nil, false, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(pool.server.timeout()))
	if err := writeFields(conn, []byte{serverRole}, pool.key, pool.serverID); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	_ = conn.SetDeadline(time.Time{})
	if strings.EqualFold(pool.server.cfg.ParentType, "tcp") {
		// Plain TCP carries no record boundary between registration and the
		// first smux SYN. Official v15.2 bridge -t tcp reads registration
		// through a temporary buffered reader, so back-to-back writes on a
		// brand-new connection can coalesce and lose the opening smux frame.
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			_ = conn.Close()
			return nil, false, ctx.Err()
		}
	}
	sess, err := smux.Client(conn, smux.DefaultConfig())
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if !stop() || ctx.Err() != nil {
		_ = sess.Close()
		return nil, false, ctx.Err()
	}
	slot.session = sess
	pool.workers.Go(func() { watchOutboundSession(pool.lifetime, sess) })
	return sess, false, nil
}

func (s *Server) serveRule(ctx context.Context, pool *bridgePool, route utils.TunnelRoute, ln net.Listener) {
	utils.Info("tunnel server exposing %s → %s", route.ListenAddr, route.TargetAddr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				return
			}
		}
		if !s.ipFilt.Allow(conn.RemoteAddr().String()) {
			conn.Close()
			continue
		}
		pool.workers.Go(func() {
			c := conn
			defer c.Close()
			if host := s.httpHostForListen(route.ListenAddr); host != "" {
				c = rewriteHTTPHostConn(c, host)
			}
			if s.p2pEnabled(route) && s.relayP2PTCP(ctx, pool, c, route) {
				return
			}
			if s.p2pEnabled(route) && s.cfg.P2POnly {
				return
			}
			stream, err := pool.open(ctx)
			if err != nil {
				return
			}
			_ = stream.SetWriteDeadline(time.Now().Add(s.timeout()))
			if err := writeStreamHeader(stream, "tcp", route.TargetAddr, pool.serverID); err != nil {
				_ = stream.Close()
				return
			}
			_ = stream.SetWriteDeadline(time.Time{})
			var payload net.Conn = stream
			if s.cfg.Compress {
				payload = transport.SnappyStream(stream)
			}
			utils.RelayContext(ctx, c, payload, 0, nil, nil, nil)
		})
	}
}

func (s *Server) p2pEnabled(route utils.TunnelRoute) bool {
	return s.cfg.P2P || route.P2P
}

func (s *Server) relayP2PTCP(ctx context.Context, pool *bridgePool, client net.Conn, route utils.TunnelRoute) bool {
	direct, err := s.openP2PConn(ctx, pool, "tcp", route)
	if err != nil {
		utils.Warn("tunnel P2P TCP %s: %v", route.TargetAddr, err)
		return false
	}
	if s.cfg.Compress {
		direct = transport.SnappyStream(direct)
	}
	utils.RelayContext(ctx, client, direct, 0, nil, nil, nil)
	return true
}

func (s *Server) openP2PConn(ctx context.Context, pool *bridgePool, proto string, route utils.TunnelRoute) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		conn, err := s.tryP2PConn(ctx, pool, proto, route)
		if err == nil || err == errNativeHandoff || attempt >= s.cfg.P2PRetry || ctx.Err() != nil {
			return conn, err
		}
	}
}

func (s *Server) timeout() time.Duration {
	if s.cfg.Timeout > 0 {
		return s.cfg.Timeout
	}
	return 10 * time.Second
}

func (s *Server) httpHostForListen(listenAddr string) string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return ""
	}
	return s.httpHosts[port]
}

func keySet(keys []string) map[string]struct{} {
	out, _ := utils.ParseKeySet(keys)
	return out
}

func parseHTTPHostRules(rules []string) map[string]string {
	out := make(map[string]string)
	for _, raw := range rules {
		parts := strings.SplitN(raw, "@", 2)
		if len(parts) != 2 {
			continue
		}
		host := strings.TrimSpace(parts[0])
		port := strings.TrimSpace(parts[1])
		if host != "" && port != "" {
			out[port] = host
		}
	}
	return out
}

func rewriteHTTPHostConn(conn net.Conn, host string) net.Conn {
	return utils.RewriteHTTPHostConn(conn, host)
}

// ─── CLIENT ──────────────────────────────────────────────────────────────────

// ClientConfig configures the client (runs behind NAT).
type ClientConfig struct {
	ParentWS     utils.WSCipherConfig
	ParentTCPS   utils.StreamCipherConfig
	BridgeAddr   string
	ParentType   string
	CertFile     string
	KeyFile      string
	CertBytes    []byte
	KeyBytes     []byte
	CABytes      []byte
	EncryptKey   string
	Compress     bool
	KCPKey       string
	KCPConfig    *transport.KCPConfig
	Timeout      time.Duration
	Jumper       string
	Key          string
	SessionCount int
	P2P          bool
	P2PPort      string
	P2PKeyFile   string
}

type Client struct {
	cfg    ClientConfig
	direct directConfig
	peers  *directPeers
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.BridgeAddr) == "" {
		return nil, fmt.Errorf("client bridge address is required")
	}
	cfg.BridgeAddr = utils.TunnelBridgeAddress(cfg.BridgeAddr)
	if cfg.Key == "" {
		cfg.Key = utils.DefaultTunnelKey
	}
	client := &Client{cfg: cfg}
	if cfg.P2P {
		var err error
		client.direct, err = newDirectConfig(cfg.BridgeAddr, cfg.P2PPort, cfg.ParentType, cfg.KCPKey, cfg.P2PKeyFile)
		if err != nil {
			return nil, err
		}
	}
	return client, nil
}

func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done != nil {
		return fmt.Errorf("tunnel client already started")
	}
	var sessions transport.KCPSessionPool
	dialer, err := c.bridgeDialer(&sessions)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	c.peers = &directPeers{ctx: ctx}
	c.cancel, c.done = cancel, make(chan struct{})
	var workers sync.WaitGroup
	for worker := 1; worker <= max(1, c.cfg.SessionCount); worker++ {
		workers.Go(func() { c.connectAndServe(ctx, dialer, worker, &workers) })
	}
	go func() {
		<-ctx.Done()
		sessions.Close()
		workers.Wait()
		c.peers.workers.Wait()
		c.mu.Lock()
		close(c.done)
		c.cancel, c.done = nil, nil
		c.mu.Unlock()
	}()
	return nil
}

func (c *Client) Stop() {
	c.mu.Lock()
	cancel, done := c.cancel, c.done
	c.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (c *Client) connectAndServe(ctx context.Context, dialer transport.Dialer, worker int, workers *sync.WaitGroup) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if err := c.serve(ctx, dialer, worker, workers); err != nil {
			if ctx.Err() != nil {
				return
			}
			utils.Warn("tunnel client: %v — retrying in 5s", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
}

func (c *Client) bridgeDialer(sessions *transport.KCPSessionPool) (transport.Dialer, error) {
	return transport.NewDialer(transport.Options{
		KCPSessions: sessions,
		Type:        c.cfg.ParentType,
		WSCipher:    c.cfg.ParentWS,
		TCPSCipher:  defaultTunnelTCPS(c.cfg.ParentTCPS),
		CertFile:    c.cfg.CertFile,
		KeyFile:     c.cfg.KeyFile,
		CertBytes:   c.cfg.CertBytes,
		KeyBytes:    c.cfg.KeyBytes,
		CABytes:     c.cfg.CABytes,
		EncryptKey:  c.cfg.EncryptKey,
		KCPKey:      c.cfg.KCPKey,
		KCPConfig:   c.cfg.KCPConfig,
		Timeout:     c.cfg.Timeout,
		Jumper:      c.cfg.Jumper,
	})
}

func (c *Client) serve(ctx context.Context, dialer transport.Dialer, worker int, workers *sync.WaitGroup) error {
	conn, err := dialer.Dial(ctx, c.cfg.BridgeAddr)
	if err != nil {
		return fmt.Errorf("dial bridge %s: %w", c.cfg.BridgeAddr, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetWriteDeadline(time.Now().Add(c.timeout()))
	if err := writeFields(conn, []byte{clientRole}, c.cfg.Key+"-"+strconv.Itoa(worker)); err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	sess, err := smux.Server(registrationConn{conn}, smux.DefaultConfig())
	if err != nil {
		conn.Close()
		return err
	}
	utils.Info("tunnel client connected to bridge %s", c.cfg.BridgeAddr)

	var headers textproto.Pipeline
	defer func() {
		_ = sess.Close()
		if c.cfg.P2P && c.cfg.SessionCount <= 1 {
			// A replacement registration has no order relationship with this
			// one. Drain accepted headers before detaching its native queues.
			end := headers.Next()
			headers.StartRequest(end)
			c.peers.discardNative("")
			headers.EndRequest(end)
		}
	}()
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return fmt.Errorf("session closed: %w", err)
		}
		seq := headers.Next()
		deadline := time.Now().Add(c.timeout())
		workers.Go(func() { c.handleStream(ctx, stream, &headers, seq, deadline, workers) })
	}
}

func (c *Client) timeout() time.Duration {
	if c.cfg.Timeout > 0 {
		return c.cfg.Timeout
	}
	return 10 * time.Second
}

func (c *Client) handleStream(ctx context.Context, stream *smux.Stream, headers *textproto.Pipeline, seq uint, deadline time.Time, workers *sync.WaitGroup) {
	closeControl := true
	defer func() {
		if closeControl {
			_ = stream.Close()
		}
	}()
	br := bufio.NewReader(stream)
	_ = stream.SetReadDeadline(deadline)
	header, err := readStreamHeader(br)
	if err != nil {
		if c.cfg.P2P {
			headers.StartRequest(seq)
			if header.protocol != "tcp" && header.protocol != "udp" {
				c.peers.discardNative(header.serverID)
			}
			headers.EndRequest(seq)
		}
		return
	}
	directRequest := header.protocol == "p2t" || header.protocol == "p2u"
	if c.cfg.P2P && !directRequest {
		// An ordinary relay can start while an earlier control header is
		// incomplete. Advance its position independently of the relay.
		workers.Go(func() {
			headers.StartRequest(seq)
			headers.EndRequest(seq)
		})
	}
	proto, targetAddr := header.protocol, header.target
	if directRequest {
		if !c.cfg.P2P {
			return
		}
		headers.StartRequest(seq)
		previous, finish := c.peers.queueControl(header.serverID)
		headers.EndRequest(seq)
		if previous != nil {
			<-previous
		}
		handoff, cancel := context.WithDeadline(ctx, deadline)
		direct, legacy, err := c.acceptDirect(handoff, stream, br, header)
		cancel()
		finish()
		if err != nil {
			if ctx.Err() == nil {
				utils.Warn("tunnel client direct connection: %v", err)
			}
			return
		}
		if legacy != "" {
			c.handleP2PStream(ctx, stream, legacy, proto, targetAddr)
			return
		}
		defer direct.Close()
		// Drain the control stream in the background until peer EOF, context
		// cancellation, or timeout so a third-party bridge (e.g. v15.2) always
		// finishes forwarding the pairing ack to the server before observing
		// EOF on the client side.
		closeControl = false
		controlStream := stream
		drainTimeout := c.timeout()
		workers.Go(func() {
			stopDrain := context.AfterFunc(ctx, func() { _ = controlStream.Close() })
			defer func() {
				stopDrain()
				_ = controlStream.Close()
			}()
			_ = controlStream.SetReadDeadline(time.Now().Add(drainTimeout))
			var drain [1]byte
			_, _ = controlStream.Read(drain[:])
		})
		if proto == "p2u" {
			if c.cfg.Compress {
				direct = transport.SnappyStream(direct)
			}
			c.forwardUDP(ctx, direct, direct, targetAddr)
		} else {
			if c.cfg.Compress {
				direct = transport.SnappyStream(direct)
			}
			c.handleP2PTCP(ctx, direct, targetAddr)
		}
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	if proto == "udp" {
		if c.cfg.Compress {
			payload := transport.SnappyStream(&utils.ReaderConn{Conn: stream, Reader: br})
			c.forwardUDP(ctx, payload, payload, targetAddr)
			return
		}
		c.forwardUDP(ctx, stream, br, targetAddr)
		return
	}
	dialer := net.Dialer{Timeout: c.timeout()}
	target, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		utils.Warn("tunnel client: dial %s: %v", targetAddr, err)
		return
	}
	defer target.Close()

	var payload net.Conn = &utils.ReaderConn{Conn: stream, Reader: br}
	if c.cfg.Compress {
		payload = transport.SnappyStream(payload)
	}
	utils.RelayContext(ctx, payload, target, 0, nil, nil, nil)
}

func (c *Client) handleP2PStream(ctx context.Context, stream *smux.Stream, line, wireProto, wireTarget string) {
	proto, conv, serverAddr, targetAddr, err := parseP2PRequest(line)
	targetAddr = utils.TunnelBridgeAddress(targetAddr)
	if err != nil || targetAddr != wireTarget ||
		!(wireProto == "p2t" && proto == "tcp" || wireProto == "p2u" && proto == "udp") {
		return
	}
	puncher, err := p2p.Prepare(0)
	if err != nil {
		utils.Warn("tunnel client: prepare P2P: %v", err)
		return
	}
	defer puncher.Close()
	stop := context.AfterFunc(ctx, func() { _ = puncher.Close() })
	defer stop()
	timeout := c.cfg.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	_ = stream.SetDeadline(time.Now().Add(timeout))
	clientAddr := puncher.AdvertiseAddrWithSTUN(serverAddr, "", p2pSTUNTimeout(timeout))
	if _, err := fmt.Fprintf(stream, "P2PREADY|%s\n", clientAddr); err != nil {
		return
	}
	key := c.cfg.KCPKey
	if key == "" {
		key = "default"
	}
	direct, err := puncher.PunchKCP(serverAddr, key, conv, timeout)
	if err != nil {
		utils.Warn("tunnel client: punch P2P %s: %v", targetAddr, err)
		return
	}
	defer direct.Close()
	var payload net.Conn = direct
	if c.cfg.Compress {
		payload = transport.SnappyStream(direct)
	}
	switch proto {
	case "tcp":
		c.handleP2PTCP(ctx, payload, targetAddr)
	case "udp":
		c.forwardUDP(ctx, payload, payload, targetAddr)
	default:
		utils.Warn("tunnel client: unknown P2P proto %s", proto)
	}
}

func (c *Client) handleP2PTCP(ctx context.Context, direct net.Conn, targetAddr string) {
	timeout := c.cfg.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	target, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		utils.Warn("tunnel client: dial P2P target %s: %v", targetAddr, err)
		return
	}
	defer target.Close()
	utils.RelayContext(ctx, direct, target, 0, nil, nil, nil)
}

func p2pSTUNTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return time.Second
	}
	probe := timeout / 4
	if probe <= 0 {
		return 250 * time.Millisecond
	}
	if probe > time.Second {
		return time.Second
	}
	return probe
}

func decodeP2PField(value string) (string, error) {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func parseP2PRequest(line string) (proto string, conv uint32, serverAddr string, targetAddr string, err error) {
	parts := strings.Split(strings.TrimSpace(line), "|")
	if len(parts) != 5 || parts[0] != "P2P" {
		err = fmt.Errorf("invalid P2P line %q", strings.TrimSpace(line))
		return
	}
	proto = parts[1]
	n, parseErr := strconv.ParseUint(parts[2], 10, 32)
	if parseErr != nil || n == 0 {
		err = fmt.Errorf("invalid P2P conversation id %q", parts[2])
		return
	}
	conv = uint32(n)
	serverAddr = parts[3]
	targetAddr, err = decodeP2PField(parts[4])
	return
}
