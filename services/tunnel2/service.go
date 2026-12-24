// Package tunnel2 implements simple multi-connection NAT traversal
// (tserver, tclient, tbridge). Each new request spawns a fresh TCP connection.
package tunnel2

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"goproxy/filter"
	"goproxy/p2p"
	"goproxy/transport"
	"goproxy/utils"
)

// ─── BRIDGE ──────────────────────────────────────────────────────────────────

type BridgeConfig struct {
	LocalTLSSingle bool
	ListenAddr  string
	LocalType   string
	CertFile    string
	KeyFile     string
	CertBytes   []byte
	KeyBytes    []byte
	CABytes     []byte
	EncryptKey  string
	Compress    bool
	KCPKey      string
	KCPConfig   *transport.KCPConfig
	Timeout     time.Duration
	IPAllowFile string
	IPDenyFile  string
	ClientKeys  []string
	P2P         bool
}

type Bridge struct {
	cfg      BridgeConfig
	ipFilt   *filter.IPFilter
	mu       sync.Mutex
	pending  map[requestKey]*pendingRequest
	waiting  map[string]int
	controls map[string]*clientControl
	changed  chan struct{}
	keys     map[string]struct{}
	cancel   context.CancelFunc
	ln       net.Listener
	done     chan struct{}
}

type pendingRequest struct {
	peer     chan *tunnelStream
	done     chan struct{}
	notified bool // protected by Bridge.mu
}

type clientControl struct {
	stream *tunnelStream
	writer chan struct{}
	p2p    bool // protected by Bridge.mu
}

func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, fmt.Errorf("tbridge listen address is required")
	}
	keys, err := utils.ParseKeySet(cfg.ClientKeys)
	if err != nil {
		return nil, err
	}
	if len(cfg.ClientKeys) > 0 && len(keys) == 0 {
		return nil, fmt.Errorf("configured tunnel key allowlist is empty")
	}
	return &Bridge{
		cfg:      cfg,
		ipFilt:   filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile),
		pending:  make(map[requestKey]*pendingRequest),
		waiting:  make(map[string]int),
		controls: make(map[string]*clientControl),
		changed:  make(chan struct{}),
		keys:     keys,
	}, nil
}

func (b *Bridge) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		return fmt.Errorf("tbridge is already running")
	}
	lOpts := transport.Options{
		TLSSingle: b.cfg.LocalTLSSingle,
		Type:     b.cfg.LocalType,
		CertFile: b.cfg.CertFile, KeyFile: b.cfg.KeyFile,
		CertBytes: b.cfg.CertBytes, KeyBytes: b.cfg.KeyBytes, CABytes: b.cfg.CABytes,
		EncryptKey: b.cfg.EncryptKey, Compress: b.cfg.Compress,
		KCPKey: b.cfg.KCPKey, KCPConfig: b.cfg.KCPConfig, Timeout: b.cfg.Timeout,
	}
	lner, err := transport.NewListener(lOpts)
	if err != nil {
		return err
	}
	ln, err := lner.Listen(ctx, b.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("tbridge listen %s: %w", b.cfg.ListenAddr, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	b.cancel = cancel
	b.ln = ln
	b.done = make(chan struct{})
	utils.Info("tbridge listening on %s", b.cfg.ListenAddr)
	go b.acceptLoop(ctx, cancel, ln)
	return nil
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

func (b *Bridge) acceptLoop(ctx context.Context, cancel context.CancelFunc, ln net.Listener) {
	var workers sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer func() {
		stop()
		cancel()
		_ = ln.Close()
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
				utils.Warn("tbridge accept: %v", err)
			}
			return
		}
		if !b.ipFilt.Allow(conn.RemoteAddr().String()) {
			conn.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			b.handleConn(ctx, conn)
		}()
	}
}

func (b *Bridge) handleConn(ctx context.Context, raw net.Conn) {
	timeout := b.cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := openTunnelStream(ctx, raw, false, timeout)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	reg, err := readRegistration(conn)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if b.keys != nil {
		if _, ok := b.keys[reg.key]; !ok {
			return
		}
	}

	switch reg.role {
	case tunnel2Control:
		b.registerControl(reg.key, conn)
	case tunnel2Client:
		b.matchClient(ctx, reg.requestKey, conn)
	case tunnel2Server, localP2PRequest:
		if peer := b.waitForClient(ctx, conn, reg, timeout); peer != nil {
			relayTCP(ctx, conn, peer)
		}
	}
}

func (b *Bridge) wakeLocked() {
	close(b.changed)
	b.changed = make(chan struct{})
}

func (b *Bridge) registerControl(key string, conn *tunnelStream) {
	control := &clientControl{stream: conn, writer: make(chan struct{}, 1)}
	if conn.reader.Buffered() > 0 {
		capability, err := conn.reader.ReadByte()
		if err != nil || capability != localP2PCapable {
			return
		}
		control.p2p = true
	}
	b.mu.Lock()
	old := b.controls[key]
	b.controls[key] = control
	b.wakeLocked()
	b.mu.Unlock()
	if old != nil {
		_ = old.stream.Close()
	}
	defer func() {
		b.mu.Lock()
		if b.controls[key] == control {
			delete(b.controls, key)
			b.wakeLocked()
		}
		b.mu.Unlock()
	}()
	// v15.2 controls only receive notices. A local P2P client may announce
	// its capability once. EOF also unregisters a quietly disconnected peer.
	var capability [1]byte
	if _, err := io.ReadFull(conn, capability[:]); err == nil && !control.p2p && capability[0] == localP2PCapable {
		b.mu.Lock()
		control.p2p = true
		b.wakeLocked()
		b.mu.Unlock()
		_, _ = io.ReadFull(conn, capability[:])
	}
}

func (b *Bridge) removePendingLocked(key requestKey, p *pendingRequest) {
	if b.pending[key] != p {
		return
	}
	delete(b.pending, key)
	b.waiting[key.key]--
	if b.waiting[key.key] == 0 {
		delete(b.waiting, key.key)
	}
}

func (b *Bridge) matchClient(ctx context.Context, key requestKey, conn *tunnelStream) {
	b.mu.Lock()
	p := b.pending[key]
	if p == nil || !p.notified {
		b.mu.Unlock()
		return
	}
	b.removePendingLocked(key, p)
	b.mu.Unlock()
	select {
	case p.peer <- conn:
		<-conn.session.CloseChan()
	case <-p.done:
	case <-ctx.Done():
	}
}

func (b *Bridge) waitForClient(ctx context.Context, server *tunnelStream, reg registration, timeout time.Duration) *tunnelStream {
	if (reg.role == localP2PRequest) != strings.HasPrefix(reg.target, "P2P|") {
		return nil
	}
	packet, err := appendFields(nil, reg.id, reg.target, reg.serverID)
	if err != nil {
		return nil
	}
	p := &pendingRequest{peer: make(chan *tunnelStream), done: make(chan struct{})}
	b.mu.Lock()
	if b.pending[reg.requestKey] != nil || b.waiting[reg.key] >= 64 || len(b.pending) >= 4096 {
		b.mu.Unlock()
		return nil
	}
	b.pending[reg.requestKey] = p
	b.waiting[reg.key]++
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.removePendingLocked(reg.requestKey, p)
		b.mu.Unlock()
		close(p.done)
	}()
	var attempted *clientControl
	for {
		b.mu.Lock()
		control, changed := b.controls[reg.key], b.changed
		canP2P := b.cfg.P2P && control != nil && control.p2p
		b.mu.Unlock()
		if reg.role == localP2PRequest && !canP2P {
			return nil
		}
		var writer chan struct{}
		if control != nil && control != attempted {
			writer = control.writer
		}
		select {
		case writer <- struct{}{}:
		case peer := <-p.peer:
			return peer
		case <-changed:
			continue
		case <-server.session.CloseChan():
			return nil
		case <-ctx.Done():
			return nil
		}
		attempted = control
		b.mu.Lock()
		current := b.controls[reg.key] == control && b.pending[reg.requestKey] == p
		if current {
			// The data connection can arrive before the control Write returns.
			p.notified = true
		}
		b.mu.Unlock()
		if !current {
			<-writer
			continue
		}
		_ = control.stream.SetWriteDeadline(time.Now().Add(timeout))
		err := utils.WriteFull(control.stream, packet)
		_ = control.stream.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = control.stream.Close()
		}
		<-writer
		if err == nil {
			break
		}
	}

	// v15.2 sends a successfully written notice once. Its data callback can
	// still arrive after another connection takes over the same control key.
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case peer := <-p.peer:
		return peer
	case <-server.session.CloseChan():
	case <-ctx.Done():
	case <-timer.C:
	}
	return nil
}

// ─── SERVER ──────────────────────────────────────────────────────────────────

type ServerConfig struct {
	BridgeAddr  string
	ParentType  string
	CertFile    string
	KeyFile     string
	CertBytes   []byte
	KeyBytes    []byte
	CABytes     []byte
	EncryptKey  string
	Compress    bool
	KCPKey      string
	KCPConfig   *transport.KCPConfig
	Timeout     time.Duration
	Jumper      string
	Key         string
	ServerID    string
	Rules       []string // "listenAddr@targetAddr"
	HTTPHosts   []string
	IsUDP       bool
	P2P         bool
	P2POnly     bool
	IPAllowFile string
	IPDenyFile  string
}

type Server struct {
	dialer    transport.Dialer
	cfg       ServerConfig
	id        string
	ipFilt    *filter.IPFilter
	httpHosts map[string]string
	cancel    context.CancelFunc
	mu        sync.Mutex
	done      chan struct{}
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.BridgeAddr) == "" {
		return nil, fmt.Errorf("tserver bridge address is required")
	}
	cfg.BridgeAddr = utils.TunnelBridgeAddress(cfg.BridgeAddr)
	if len(cfg.Rules) == 0 {
		return nil, fmt.Errorf("tserver requires at least one route")
	}
	id := cfg.ServerID
	if id == "" {
		var err error
		id, err = newTunnelID()
		if err != nil {
			return nil, err
		}
	}
	sampleReqID, err := newTunnelID()
	if err != nil {
		return nil, err
	}
	for _, rule := range cfg.Rules {
		route, err := utils.ParseTunnelRoute(rule, cfg.Key, cfg.IsUDP)
		if err != nil {
			return nil, err
		}
		// Both protocols have four-byte destination prefixes and request IDs are 40 bytes.
		reg := registration{requestKey: requestKey{route.ClientKey, sampleReqID, id}, role: tunnel2Server, target: "tcp:" + route.TargetAddr}
		if _, err := reg.packet(false); err != nil {
			return nil, err
		}
	}
	return &Server{
		cfg:       cfg,
		id:        id,
		ipFilt:    filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile),
		httpHosts: parseHTTPHostRules(cfg.HTTPHosts),
	}, nil
}

func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		return fmt.Errorf("tserver is already running")
	}
	var sessions transport.KCPSessionPool
	dialer, err := transport.NewDialer(transport.Options{
		KCPSessions: &sessions, Type: s.cfg.ParentType,
		CertFile: s.cfg.CertFile, KeyFile: s.cfg.KeyFile, CertBytes: s.cfg.CertBytes, KeyBytes: s.cfg.KeyBytes, CABytes: s.cfg.CABytes,
		EncryptKey: s.cfg.EncryptKey, Compress: s.cfg.Compress, KCPKey: s.cfg.KCPKey,
		KCPConfig: s.cfg.KCPConfig, Timeout: s.cfg.Timeout, Jumper: s.cfg.Jumper,
	})
	if err != nil {
		return err
	}
	var listeners []net.Listener
	var sockets []net.PacketConn
	var serve []func(context.Context)
	closeResources := sync.OnceFunc(func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		for _, pc := range sockets {
			_ = pc.Close()
		}
		sessions.Close()
	})
	ctx, cancel := context.WithCancel(ctx)
	for _, raw := range s.cfg.Rules {
		route, err := utils.ParseTunnelRoute(raw, s.cfg.Key, s.cfg.IsUDP)
		if err != nil {
			closeResources()
			cancel()
			return err
		}
		if route.P2P || s.cfg.P2P {
			utils.Info("tserver route %s will try P2P and fall back to bridge relay if needed", raw)
		}
		if route.UDP {
			pc, err := net.ListenPacket("udp", route.ListenAddr)
			if err != nil {
				closeResources()
				cancel()
				return fmt.Errorf("tserver UDP listen %s: %w", route.ListenAddr, err)
			}
			sockets = append(sockets, pc)
			serve = append(serve, func(ctx context.Context) { s.serveUDPRule(ctx, route, pc) })
			continue
		}
		ln, err := net.Listen("tcp", route.ListenAddr)
		if err != nil {
			closeResources()
			cancel()
			return fmt.Errorf("tserver TCP listen %s: %w", route.ListenAddr, err)
		}
		listeners = append(listeners, ln)
		serve = append(serve, func(ctx context.Context) { s.serveTCPRule(ctx, route, ln) })
	}
	s.cancel, s.done = cancel, make(chan struct{})
	s.dialer = dialer
	stop := context.AfterFunc(ctx, closeResources)
	go func() {
		var workers sync.WaitGroup
		for _, run := range serve {
			workers.Add(1)
			go func() {
				defer workers.Done()
				run(ctx)
			}()
		}
		workers.Wait()
		stop()
		closeResources()
		cancel()
		s.mu.Lock()
		close(s.done)
		s.cancel, s.done, s.dialer = nil, nil, nil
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

func (s *Server) serveTCPRule(ctx context.Context, route utils.TunnelRoute, ln net.Listener) {
	utils.Info("tserver exposing %s → %s", route.ListenAddr, route.TargetAddr)

	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if !s.ipFilt.Allow(conn.RemoteAddr().String()) {
			conn.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			s.relayTCP(ctx, conn, route)
		}()
	}
}

func (s *Server) relayTCP(ctx context.Context, client net.Conn, route utils.TunnelRoute) {
	defer client.Close()
	if host := s.httpHostForListen(route.ListenAddr); host != "" {
		client = utils.RewriteHTTPHostConn(client, host)
	}
	if s.p2pEnabled(route) && s.relayP2PTCP(ctx, client, route) {
		return
	}
	if s.p2pEnabled(route) && s.cfg.P2POnly {
		return
	}
	bridge, err := s.openRequest(ctx, route, tunnel2Server, "tcp:"+route.TargetAddr)
	if err != nil {
		utils.Warn("tserver dial bridge: %v", err)
		return
	}
	relayTCP(ctx, client, bridge)
}

func (s *Server) httpHostForListen(listenAddr string) string {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return ""
	}
	return s.httpHosts[port]
}

func parseHTTPHostRules(rules []string) map[string]string {
	out := make(map[string]string)
	for _, raw := range rules {
		parts := strings.SplitN(raw, "@", 2)
		if len(parts) != 2 {
			continue
		}
		host, port := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if host != "" && port != "" {
			out[port] = host
		}
	}
	return out
}

func (s *Server) p2pEnabled(route utils.TunnelRoute) bool {
	return s.cfg.P2P || route.P2P
}

func (s *Server) relayP2PTCP(ctx context.Context, client net.Conn, route utils.TunnelRoute) bool {
	direct, err := s.openP2PConn(ctx, "tcp", route)
	if err != nil {
		utils.Warn("tserver P2P TCP %s: %v", route.TargetAddr, err)
		return false
	}
	defer direct.Close()
	relayTCP(ctx, client, direct)
	return true
}

func (s *Server) openP2PConn(ctx context.Context, proto string, route utils.TunnelRoute) (net.Conn, error) {
	puncher, err := p2p.Prepare(0)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = puncher.Close() })
	defer stop()
	timeout := s.timeout()
	conv := randomConv()
	serverAddr := puncher.AdvertiseAddrWithSTUN(s.cfg.BridgeAddr, "", p2pSTUNTimeout(timeout))
	target := fmt.Sprintf("P2P|%s|%d|%s|%s", proto, conv, serverAddr, encodeP2PField(route.TargetAddr))
	bridge, err := s.openRequest(ctx, route, localP2PRequest, target)
	if err != nil {
		puncher.Close() //nolint:errcheck
		return nil, err
	}
	defer bridge.Close()
	_ = bridge.SetDeadline(time.Now().Add(timeout))
	line, err := bufio.NewReaderSize(bridge, maxRegistration).ReadSlice('\n')
	if err != nil {
		puncher.Close() //nolint:errcheck
		return nil, err
	}
	parts := strings.Split(strings.TrimSpace(string(line)), "|")
	if len(parts) != 2 || parts[0] != "P2PREADY" {
		puncher.Close() //nolint:errcheck
		return nil, fmt.Errorf("unexpected P2P response")
	}
	key := s.cfg.KCPKey
	if key == "" {
		key = "default"
	}
	direct, err := puncher.PunchKCP(parts[1], key, conv, timeout)
	if err != nil {
		puncher.Close() //nolint:errcheck
		return nil, err
	}
	return direct, nil
}

func (s *Server) openRequest(ctx context.Context, route utils.TunnelRoute, role byte, target string) (*tunnelStream, error) {
	id, err := newTunnelID()
	if err != nil {
		return nil, err
	}
	reg := registration{role: role, target: target, requestKey: requestKey{key: route.ClientKey, id: id, serverID: s.id}}
	return dialRegistration(ctx, s.dialer, s.cfg.BridgeAddr, s.timeout(), reg, false)
}

func (s *Server) timeout() time.Duration {
	if s.cfg.Timeout > 0 {
		return s.cfg.Timeout
	}
	return 10 * time.Second
}

// ─── CLIENT ──────────────────────────────────────────────────────────────────

type ClientConfig struct {
	BridgeAddr string
	ParentType string
	CertFile   string
	KeyFile    string
	CertBytes  []byte
	KeyBytes   []byte
	CABytes    []byte
	EncryptKey string
	Compress   bool
	KCPKey     string
	KCPConfig  *transport.KCPConfig
	Timeout    time.Duration
	Jumper     string
	Key        string
	IsUDP      bool
	P2P        bool
}

type TClient struct {
	cfg    ClientConfig
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func NewClient(cfg ClientConfig) (*TClient, error) {
	if strings.TrimSpace(cfg.BridgeAddr) == "" {
		return nil, fmt.Errorf("tclient bridge address is required")
	}
	cfg.BridgeAddr = utils.TunnelBridgeAddress(cfg.BridgeAddr)
	if cfg.Key == "" {
		cfg.Key = utils.DefaultTunnelKey
	}
	reg := registration{role: tunnel2Control, requestKey: requestKey{key: cfg.Key}}
	if _, err := reg.packet(cfg.P2P); err != nil {
		return nil, err
	}
	return &TClient{cfg: cfg}, nil
}

func (c *TClient) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done != nil {
		return fmt.Errorf("tclient is already running")
	}
	var sessions transport.KCPSessionPool
	dialer, err := transport.NewDialer(transport.Options{
		KCPSessions: &sessions,
		Type: c.cfg.ParentType, CertFile: c.cfg.CertFile, KeyFile: c.cfg.KeyFile,
		CertBytes: c.cfg.CertBytes, KeyBytes: c.cfg.KeyBytes, CABytes: c.cfg.CABytes,
		EncryptKey: c.cfg.EncryptKey, Compress: c.cfg.Compress,
		KCPKey: c.cfg.KCPKey, KCPConfig: c.cfg.KCPConfig, Timeout: c.cfg.Timeout, Jumper: c.cfg.Jumper,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	c.cancel, c.done = cancel, make(chan struct{})
	closeSessions := sync.OnceFunc(sessions.Close)
	stop := context.AfterFunc(ctx, closeSessions)
	go func() {
		c.listenBridge(ctx, dialer)
		cancel()
		stop()
		closeSessions()
		c.mu.Lock()
		close(c.done)
		c.cancel, c.done = nil, nil
		c.mu.Unlock()
	}()
	return nil
}

func (c *TClient) Stop() {
	c.mu.Lock()
	cancel, done := c.cancel, c.done
	c.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (c *TClient) listenBridge(ctx context.Context, dialer transport.Dialer) {
	var workers sync.WaitGroup
	defer workers.Wait()
	reg := registration{role: tunnel2Control, requestKey: requestKey{key: c.cfg.Key}}
	for ctx.Err() == nil {
		conn, err := dialRegistration(ctx, dialer, c.cfg.BridgeAddr, c.timeout(), reg, c.cfg.P2P)
		if err == nil {
			for {
				// A control may be idle indefinitely. Time out a partial notice
				// only after the bridge has started sending it.
				if _, err := conn.reader.Peek(1); err != nil {
					break
				}
				_ = conn.SetReadDeadline(time.Now().Add(c.timeout()))
				notice, err := readNotice(conn, c.cfg.Key)
				_ = conn.SetReadDeadline(time.Time{})
				if err != nil {
					break
				}
				workers.Add(1)
				go func() {
					defer workers.Done()
					c.openBridgeConn(ctx, dialer, notice)
				}()
			}
			_ = conn.Close()
		} else if ctx.Err() == nil {
			utils.Warn("tclient register: %v", err)
		}
		if !waitContext(ctx, time.Second) {
			return
		}
	}
}

func (c *TClient) openBridgeConn(ctx context.Context, dialer transport.Dialer, reg registration) {
	conn, err := dialRegistration(ctx, dialer, c.cfg.BridgeAddr, c.timeout(), reg, false)
	if err != nil {
		if ctx.Err() == nil {
			utils.Warn("tclient register data connection: %v", err)
		}
		return
	}
	defer conn.Close()
	c.handleBridgeConn(ctx, conn, reg.target)
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (c *TClient) handleBridgeConn(ctx context.Context, conn net.Conn, destination string) {
	if strings.HasPrefix(destination, "P2P|") {
		c.handleP2PBridgeConn(ctx, conn, destination)
		return
	}
	proto, targetAddr, ok := strings.Cut(destination, ":")
	targetAddr = utils.TunnelBridgeAddress(targetAddr)
	if !ok || (proto != "tcp" && proto != "udp") {
		return
	}
	if proto == "udp" {
		c.forwardUDP(ctx, conn, targetAddr, false)
		return
	}
	dialer := net.Dialer{Timeout: c.timeout()}
	target, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		utils.Warn("tclient dial %s: %v", targetAddr, err)
		return
	}
	relayTCP(ctx, conn, target)
}

func (c *TClient) handleP2PBridgeConn(ctx context.Context, bridgeConn net.Conn, line string) {
	if !c.cfg.P2P {
		utils.Warn("tclient: P2P request rejected because --p2p is disabled")
		return
	}
	proto, conv, serverAddr, targetAddr, err := parseP2PRequest(line)
	targetAddr = utils.TunnelBridgeAddress(targetAddr)
	if err != nil {
		utils.Warn("tclient: invalid P2P request: %v", err)
		return
	}
	puncher, err := p2p.Prepare(0)
	if err != nil {
		utils.Warn("tclient: prepare P2P: %v", err)
		return
	}
	defer puncher.Close()
	stop := context.AfterFunc(ctx, func() { _ = puncher.Close() })
	defer stop()
	timeout := c.timeout()
	_ = bridgeConn.SetDeadline(time.Now().Add(timeout))
	clientAddr := puncher.AdvertiseAddrWithSTUN(serverAddr, "", p2pSTUNTimeout(timeout))
	if _, err := fmt.Fprintf(bridgeConn, "P2PREADY|%s\n", clientAddr); err != nil {
		return
	}
	key := c.cfg.KCPKey
	if key == "" {
		key = "default"
	}
	direct, err := puncher.PunchKCP(serverAddr, key, conv, timeout)
	if err != nil {
		utils.Warn("tclient: punch P2P %s: %v", targetAddr, err)
		return
	}
	_ = bridgeConn.Close()
	defer direct.Close()
	switch proto {
	case "tcp":
		c.handleBridgeConn(ctx, direct, "tcp:"+targetAddr)
	case "udp":
		c.forwardUDP(ctx, direct, targetAddr, true)
	default:
		utils.Warn("tclient: unknown P2P proto %s", proto)
	}
}

func (c *TClient) timeout() time.Duration {
	if c.cfg.Timeout > 0 {
		return c.cfg.Timeout
	}
	return 10 * time.Second
}

func randomConv() uint32 {
	var conv uint32
	if err := binary.Read(rand.Reader, binary.LittleEndian, &conv); err != nil || conv == 0 {
		conv = uint32(time.Now().UnixNano())
	}
	if conv == 0 {
		conv = 1
	}
	return conv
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

func encodeP2PField(value string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(value))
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
