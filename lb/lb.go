package lb

import (
	"context"
	"crypto/md5"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"goproxy/transport"
	"goproxy/utils"

	"golang.org/x/crypto/ssh"
)

type Method string

const (
	RoundRobin Method = "roundrobin"
	LeastConn  Method = "leastconn"
	LeastTime  Method = "leasttime"
	Hash       Method = "hash"
	Weight     Method = "weight"
	Batch      Method = "batch"
)

func ValidMethod(method Method) bool {
	switch method {
	case "", RoundRobin, LeastConn, LeastTime, Hash, Weight, Batch:
		return true
	default:
		return false
	}
}

type Upstream struct {
	Addr   string
	Weight int
	conns  int64
	rtt    int64 // nanoseconds
	health atomic.Int32
}

const (
	untested int32 = iota
	healthy
	unavailable
)

func (u *Upstream) IsAlive() bool { return u.health.Load() == healthy }
func (u *Upstream) SetAlive(v bool) {
	if v {
		u.health.Store(healthy)
	} else {
		u.health.Store(unavailable)
	}
}
func (u *Upstream) Conns() int64    { return atomic.LoadInt64(&u.conns) }
func (u *Upstream) AddConn(d int64) { atomic.AddInt64(&u.conns, d) }

// Track counts the established parent connection until its owner closes it.
func (u *Upstream) Track(conn net.Conn) net.Conn {
	if u == nil {
		return conn
	}
	u.AddConn(1)
	return &countedConn{Conn: conn, upstream: u}
}

type countedConn struct {
	net.Conn
	upstream *Upstream
	once     sync.Once
}

type writerOnly struct{ io.Writer }

func (c *countedConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(writerOnly{c.Conn}, r)
}

func (c *countedConn) CloseWrite() error { return utils.CloseWrite(c.Conn) }

func (c *countedConn) Close() error {
	defer c.once.Do(func() { c.upstream.AddConn(-1) })
	return c.Conn.Close()
}

func (u *Upstream) RTT() time.Duration {
	return time.Duration(atomic.LoadInt64(&u.rtt))
}
func (u *Upstream) SetRTT(d time.Duration) {
	atomic.StoreInt64(&u.rtt, int64(d))
}

// Observe records the outcome and latency of an actual proxy connection.
func (u *Upstream) Observe(d time.Duration, success bool) {
	if u == nil {
		return
	}
	if success && d > 0 {
		u.SetRTT(d)
	}
	u.SetAlive(success)
}

// Dial measures the connection to the parent. A parent's subsequent HTTP or
// SOCKS reply about a particular destination cannot take it out of the pool.
func (u *Upstream) Dial(ctx context.Context, opts transport.Options, addr string) (net.Conn, error) {
	dialer, err := transport.NewDialer(opts)
	if err != nil {
		u.Observe(0, false)
		return nil, err
	}
	if u == nil {
		return dialer.Dial(ctx, addr)
	}
	start := time.Now()
	conn, err := dialer.Dial(ctx, addr)
	if err == nil && opts.Type == "kcp" {
		// smux can open a stream before the remote KCP endpoint replies.
		return &kcpResponseConn{Conn: conn, observed: sync.OnceFunc(func() {
			u.Observe(time.Since(start), true)
		})}, nil
	}
	if ctx.Err() == nil {
		// SSH combines parent authentication and opening the destination
		// channel in Dial. A channel rejection came from a connected peer.
		var refused *ssh.OpenChannelError
		u.Observe(time.Since(start), err == nil || errors.As(err, &refused))
	}
	return conn, err
}

type kcpResponseConn struct {
	net.Conn
	observed func()
}

func (c *kcpResponseConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observed()
	}
	return n, err
}

func (c *kcpResponseConn) CloseWrite() error { return utils.CloseWrite(c.Conn) }

// Balancer selects an upstream using a configurable strategy.
type Balancer struct {
	upstreams    []*Upstream
	method       Method
	hashByTarget bool
	onlyHA       bool
	haNode       *Upstream
	selectMu     sync.Mutex // protects haNode and the round-robin cursor
	rrIdx        int

	retryTime time.Duration
	timeout   time.Duration
	probe     ProbeRoute
	ctx       context.Context
	cancel    context.CancelFunc
	stopped   chan struct{}
	closeOnce sync.Once
}

func New(addrs []string, method Method, hashByTarget, onlyHA bool, retryTime, timeout time.Duration) *Balancer {
	return NewNetwork(addrs, method, hashByTarget, onlyHA, retryTime, timeout, "tcp")
}

func NewNetwork(addrs []string, method Method, hashByTarget, onlyHA bool, retryTime, timeout time.Duration, network string) *Balancer {
	return NewWithProbe(addrs, method, hashByTarget, onlyHA, retryTime, timeout, ProbeRoute{Network: network})
}

// ProbeRoute configures parent health checks for proxy services and forwarders.
type ProbeRoute struct {
	Network    string
	Jumper     *url.URL
	Resolver   *utils.DNSResolver
	Bind       *utils.BindSelector
	Listeners  []string
	MirrorPort bool
	Parent     transport.Options
	// Reverse HTTP serves its configured origins immediately.
	InitiallyHealthy bool
	// DisableHealthCheck marks all upstreams alive and skips background probes.
	DisableHealthCheck bool
	// ProxyProtocol selects the -P URL parser for HTTP, SOCKS and SPS.
	// Raw TCP forwarders also allow port zero for mirrored listeners.
	ProxyProtocol string
}

func NewWithProbe(addrs []string, method Method, hashByTarget, onlyHA bool, retryTime, timeout time.Duration, probe ProbeRoute) *Balancer {
	if !ValidMethod(method) || method == "" {
		method = RoundRobin
	}
	if retryTime <= 0 {
		retryTime = 5 * time.Second
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if strings.TrimSpace(probe.Network) == "" {
		probe.Network = "tcp"
	}
	probe.Listeners = append([]string(nil), probe.Listeners...)
	ups := make([]*Upstream, 0, len(addrs))
	allWeighted := len(addrs) > 0
	for _, addr := range addrs {
		host, w := utils.SplitUpstreamWeight(addr)
		if strings.TrimSpace(host) == "" {
			allWeighted = false
			continue
		}
		if w <= 0 {
			allWeighted = false
			w = 1
		}
		u := &Upstream{Addr: host, Weight: w}
		if probe.InitiallyHealthy || probe.DisableHealthCheck {
			u.SetAlive(true)
		}
		ups = append(ups, u)
	}
	if !allWeighted {
		for _, upstream := range ups {
			upstream.Weight = 1
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &Balancer{
		upstreams:    ups,
		method:       method,
		hashByTarget: hashByTarget,
		onlyHA:       onlyHA,
		retryTime:    retryTime,
		timeout:      timeout,
		probe:        probe,
		ctx:          ctx,
		cancel:       cancel,
		stopped:      make(chan struct{}),
	}
	if probe.InitiallyHealthy {
		b.rrIdx = -1 // Reverse HTTP begins with the first configured origin.
	}
	if len(ups) < 2 || probe.DisableHealthCheck {
		close(b.stopped)
	} else {
		go b.healthCheck()
	}
	return b
}

func (b *Balancer) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		b.cancel()
		<-b.stopped
	})
}

// SelectParent resolves per-request policy before consulting the configured
// pool. An explicit list with no entries must fail at this hop.
func (b *Balancer) SelectParent(dynamic, clientAddr, target string) (string, *Upstream, error) {
	if dynamic != "" {
		addr := utils.SelectUpstream(dynamic)
		if addr == "" {
			return "", nil, errors.New("upstream policy contains no endpoints")
		}
		return addr, nil, nil
	}
	if b != nil {
		if node := b.Select(clientAddr, target); node != nil {
			return node.Addr, node, nil
		}
	}
	return "", nil, errors.New("no upstream available")
}

func (b *Balancer) Select(clientAddr, targetAddr string) *Upstream {
	switch len(b.upstreams) {
	case 0:
		return nil
	case 1:
		return b.upstreams[0]
	}
	if b.onlyHA || b.method == RoundRobin {
		b.selectMu.Lock()
		defer b.selectMu.Unlock()
	}
	if b.onlyHA && b.haNode != nil && b.haNode.IsAlive() {
		return b.haNode
	}
	node := b.pick(clientAddr, targetAddr)
	if node == nil && b.onlyHA {
		if b.haNode != nil && b.haNode.health.Load() == untested {
			return b.haNode
		}
		// A standby can serve traffic before its second successful probe.
		// Advance past the failed parent even when no standby is confirmed.
		next := (slices.Index(b.upstreams, b.haNode) + 1) % len(b.upstreams)
		node = b.upstreams[next]
	}
	if node == nil {
		first := b.upstreams[0]
		if first.health.Load() == untested {
			return first
		}
		// v15.2 switches to a random parent after the first has been sampled.
		return b.upstreams[rand.Intn(len(b.upstreams))]
	}
	if b.onlyHA {
		b.haNode = node
	}
	return node
}

func (b *Balancer) pick(clientAddr, targetAddr string) *Upstream {
	switch b.method {
	case LeastConn:
		return minByInt64(b.upstreams, (*Upstream).Conns)
	case LeastTime:
		var best *Upstream
		var fastest time.Duration
		for _, u := range b.upstreams {
			if !u.IsAlive() {
				continue
			}
			if rtt := u.RTT(); best == nil || (rtt > 0 && rtt <= fastest) {
				best, fastest = u, rtt
			}
		}
		return best
	case Hash:
		key := clientAddr
		if b.hashByTarget {
			key = targetAddr
		}
		if host, _, err := net.SplitHostPort(key); err == nil {
			key = host
		}
		// v15.2 sums the digest bytes over the host, then walks the original
		// list past unavailable nodes. MD5 is used only for routing affinity.
		offset := 0
		for _, v := range md5.Sum([]byte(key)) {
			offset += int(v)
		}
		_, node := b.nextAlive(offset % len(b.upstreams))
		return node
	case Weight:
		return minByInt64(b.upstreams, func(u *Upstream) int64 { return u.Conns() / int64(u.Weight) })
	case Batch:
		return b.pickBatch()
	default: // roundrobin
		idx, node := b.nextAlive((b.rrIdx + 1) % len(b.upstreams))
		if node != nil {
			b.rrIdx = idx
		}
		return node
	}
}

func (b *Balancer) nextAlive(index int) (int, *Upstream) {
	for range b.upstreams {
		if u := b.upstreams[index]; u.IsAlive() {
			return index, u
		}
		index = (index + 1) % len(b.upstreams)
	}
	return -1, nil
}

func (b *Balancer) pickBatch() *Upstream {
	if len(b.upstreams) == 0 {
		return nil
	}
	candidates := make([]*Upstream, 0, len(b.upstreams))
	for _, u := range b.upstreams {
		if u.IsAlive() {
			candidates = append(candidates, u)
		}
	}
	if len(candidates) == 0 {
		candidates = b.upstreams
	}
	type batchResult struct {
		upstream *Upstream
		elapsed  time.Duration
		err      error
	}
	probeCtx, cancel := context.WithTimeout(b.ctx, b.timeout)
	defer cancel()
	results := make(chan batchResult, len(candidates))
	var listener string
	if len(b.probe.Listeners) > 0 {
		listener = b.probe.Listeners[0]
	}
	for _, u := range candidates {
		go func(u *Upstream) {
			probe := b.probe
			addr := healthCheckAddr(u.Addr)
			if probe.ProxyProtocol != "" {
				ep, err := utils.ParseUpstreamEndpoint(u.Addr, probe.ProxyProtocol)
				if err != nil {
					results <- batchResult{upstream: u, err: err}
					return
				}
				probe.Parent = probe.Parent.WithUpstream(ep)
			}
			start := time.Now()
			err := probe.check(probeCtx, addr, listener, b.timeout)
			results <- batchResult{upstream: u, elapsed: time.Since(start), err: err}
		}(u)
	}
	for range len(candidates) {
		res := <-results
		if res.err == nil {
			cancel()
			res.upstream.Observe(res.elapsed, true)
			return res.upstream
		}
	}
	for _, u := range b.upstreams {
		if u.IsAlive() {
			return u
		}
	}
	return b.upstreams[0]
}

func (b *Balancer) healthCheck() {
	defer close(b.stopped)
	var workers sync.WaitGroup
	for _, upstream := range b.upstreams {
		workers.Go(func() { b.checkUpstream(upstream) })
	}
	workers.Wait()
}

func (b *Balancer) checkUpstream(u *Upstream) {
	probe := b.probe
	addr := healthCheckAddr(u.Addr)
	if probe.ProxyProtocol != "" {
		ep, err := utils.ParseUpstreamEndpoint(u.Addr, probe.ProxyProtocol)
		if err != nil {
			u.SetAlive(false)
			return
		}
		probe.Parent = probe.Parent.WithUpstream(ep)
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	listenerIndex := 0
	var successes, failures int
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-timer.C:
		}
		var listener string
		if n := len(probe.Listeners); n != 0 {
			listener = probe.Listeners[listenerIndex]
			listenerIndex = (listenerIndex + 1) % n
		}
		start := time.Now()
		err := probe.check(b.ctx, addr, listener, b.timeout)
		elapsed := time.Since(start)
		if b.ctx.Err() != nil {
			return
		}
		u.SetRTT(elapsed)
		u.health.CompareAndSwap(untested, unavailable)
		// The opposite counter is reset only on a confirmed transition.
		// A single intervening sample does not erase a pending recovery.
		if err != nil {
			if failures == 2 {
				successes = 0
				u.SetAlive(false)
			} else {
				failures++
			}
		} else {
			if successes == 1 {
				failures = 0
				u.SetAlive(true)
			} else {
				successes++
			}
		}
		timer.Reset(b.retryTime)
	}
}

func (p ProbeRoute) check(ctx context.Context, addr, listener string, timeout time.Duration) error {
	if p.ProxyProtocol != "" && p.Parent.Type != "quic" {
		// Only a resolved address reaches the ordinary heartbeat's TCP dial.
		// DNS and connect each have a full timeout, both bounded by shutdown.
		peer, err := p.resolveTCPParent(ctx, addr, timeout)
		if err != nil {
			return err
		}
		conn, err := utils.DialTCPFrom(ctx, peer, "", timeout)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	peer := addr
	if p.Jumper != nil {
		peer = p.Jumper.Host
	}
	source, err := p.Bind.SelectForPeer(listener, peer)
	if err != nil {
		return err
	}
	if p.MirrorPort {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return err
		}
		_, port, err := net.SplitHostPort(listener)
		if err != nil {
			return err
		}
		addr = net.JoinHostPort(host, port)
	}
	if p.Parent.Type == "quic" {
		opts := p.Parent
		opts.LocalIP, opts.Timeout = source, timeout
		if p.Resolver != nil {
			opts.Resolver = p.Resolver
		}
		if p.Jumper != nil {
			opts.Jumper = p.Jumper.String()
		}
		return transport.ProbeQUIC(ctx, addr, opts)
	}
	// The v15.2 default probe uses TCP, including for KCP parents. A
	// successful local UDP dial would give no evidence of a remote KCP peer.
	var conn net.Conn
	if p.Jumper != nil {
		conn, err = utils.DialJumper(ctx, addr, p.Jumper, timeout, source, p.Resolver)
	} else {
		if p.Resolver != nil {
			addr, err = p.Resolver.ResolveAddrFrom(ctx, addr, source)
			if err != nil {
				return err
			}
		}
		switch p.Network {
		case "tcp":
			conn, err = utils.DialTCPFrom(ctx, addr, source, timeout)
		case "udp":
			conn, err = utils.DialUDPFrom(ctx, addr, source, timeout)
		default:
			conn, err = (&net.Dialer{}).DialContext(ctx, p.Network, addr)
		}
	}
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (p ProbeRoute) resolveTCPParent(ctx context.Context, addr string, timeout time.Duration) (string, error) {
	if p.Resolver != nil {
		return p.Resolver.ResolveAddrFromTimeout(ctx, addr, "", timeout)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", &net.DNSError{Err: "no address records", Name: host, IsNotFound: true}
	}
	// ResolveHost selects one IPv4 address when available, otherwise one IPv6.
	var ipv4 []net.IPAddr
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			ipv4 = append(ipv4, ip)
		}
	}
	if len(ipv4) != 0 {
		ips = ipv4
	}
	return net.JoinHostPort(ips[rand.Intn(len(ips))].String(), port), nil
}

func healthCheckAddr(raw string) string {
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			if u.Port() == "" {
				switch u.Scheme {
				case "http":
					return net.JoinHostPort(u.Hostname(), "80")
				case "https":
					return net.JoinHostPort(u.Hostname(), "443")
				}
			}
			return u.Host
		}
	}
	if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		raw = raw[:slash]
	}
	if query := strings.IndexByte(raw, '?'); query >= 0 {
		raw = raw[:query]
	}
	return raw
}

// Helpers

func minByInt64(ups []*Upstream, fn func(*Upstream) int64) *Upstream {
	var best *Upstream
	var minimum int64
	for _, u := range ups {
		if !u.IsAlive() {
			continue
		}
		if value := fn(u); best == nil || value <= minimum {
			best, minimum = u, value
		}
	}
	return best
}
