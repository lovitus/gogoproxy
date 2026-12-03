package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"goproxy/utils"

	"github.com/quic-go/quic-go"
)

// -----------------------------------------------------------------------
// QUIC transport
//
// LocalType / ParentType = "quic"
//
// Each QUIC connection carries one bidirectional stream, exposed as a
// net.Conn. Multiplexing is left to the caller (same as the KCP transport).
// -----------------------------------------------------------------------

// With the newer ALPN each endpoint opens one empty unidirectional stream
// after consuming FIN or abandoning its read side. The business stream and
// the original ALPN stay compatible with earlier peers.
const quicReceiptProtocol = "goproxy-quic-v2"
const quicLegacyProtocol = "goproxy-quic"
const quicDrainTimeout = 30 * time.Second

// quicConn wraps a *quic.Stream + *quic.Conn as a net.Conn.
type quicConn struct {
	stream     *quic.Stream
	conn       *quic.Conn
	closeOnce  sync.Once
	closeErr   error
	writeMu    sync.Mutex
	deadlineMu sync.Mutex
	closed     atomic.Bool
	receipt    sync.Once
}

func (c *quicConn) Read(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.stream.Read(b)
	if err == io.EOF {
		c.finishReading()
	}
	return n, err
}

func (c *quicConn) finishReading() {
	c.receipt.Do(func() {
		if c.conn.ConnectionState().TLS.NegotiatedProtocol == quicReceiptProtocol {
			if ack, err := c.conn.OpenUniStream(); err == nil {
				_ = ack.Close()
			}
		}
	})
}

func (c *quicConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.stream.Write(b)
	if err != nil && c.closed.Load() {
		return n, net.ErrClosed
	}
	return n, err
}
func (c *quicConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.stream.Close()
}
func (c *quicConn) Close() error {
	c.closeOnce.Do(func() {
		c.deadlineMu.Lock()
		c.closed.Store(true)
		// Interrupt a flow-controlled Write while preserving its accepted
		// prefix. No concurrent caller may clear this deadline afterwards.
		_ = c.stream.SetWriteDeadline(time.Now())
		c.deadlineMu.Unlock()
		c.stream.CancelRead(0)
		c.writeMu.Lock()
		c.closeErr = c.stream.Close()
		c.writeMu.Unlock()
		c.finishReading()
		go c.drain()
	})
	return c.closeErr
}

func (c *quicConn) drain() {
	// Closing the QUIC connection immediately discards pending stream data,
	// including FIN. Bound how long a legacy or disconnected reader can linger.
	ctx, cancel := context.WithTimeout(c.conn.Context(), quicDrainTimeout)
	defer cancel()
	if c.conn.ConnectionState().TLS.NegotiatedProtocol == quicReceiptProtocol {
		_, _ = c.conn.AcceptUniStream(ctx)
	} else {
		<-ctx.Done()
	}
	_ = c.conn.CloseWithError(0, "stream closed")
}

func (c *quicConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
func (c *quicConn) SetDeadline(t time.Time) error {
	if err := c.SetWriteDeadline(t); err != nil {
		return err
	}
	return c.SetReadDeadline(t)
}
func (c *quicConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.stream.SetReadDeadline(t)
}
func (c *quicConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.stream.SetWriteDeadline(t)
}

// -----------------------------------------------------------------------
// QUIC Dialer
// -----------------------------------------------------------------------

type quicDialer struct {
	tlsCfg   *tls.Config
	timeout  time.Duration
	resolver *utils.DNSResolver
	local    netip.Addr
}

func newQUICDialer(opts Options) (*quicDialer, error) {
	tlsCfg, err := LoadTLSClientConfig(opts.CertFile, opts.KeyFile, opts.CertBytes, opts.KeyBytes, opts.TLSSingle, opts.CABytes)
	if err != nil {
		return nil, fmt.Errorf("quic dialer TLS: %w", err)
	}
	local, err := utils.SourceIP(opts.LocalIP)
	if err != nil {
		return nil, fmt.Errorf("QUIC source address: %w", err)
	}
	tlsCfg.NextProtos = []string{quicReceiptProtocol, quicLegacyProtocol}
	return &quicDialer{tlsCfg: tlsCfg, timeout: transportTimeout(opts.Timeout), resolver: opts.dnsResolver(), local: local}, nil
}

func (d *quicDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx2, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	qconn, err := d.connect(ctx2, addr)
	if err != nil {
		return nil, err
	}
	stream, err := qconn.OpenStreamSync(ctx2)
	if err != nil {
		_ = qconn.CloseWithError(0, "stream open failed")
		return nil, fmt.Errorf("quic open stream: %w", err)
	}
	return &quicConn{stream: stream, conn: qconn}, nil
}

// ProbeQUIC authenticates the configured parent without opening a business stream.
func ProbeQUIC(ctx context.Context, addr string, opts Options) error {
	if _, err := utils.ParseParentJumper(opts.Jumper, "quic"); err != nil {
		return err
	}
	d, err := newQUICDialer(opts)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	conn, err := d.connect(ctx, addr)
	if err != nil {
		return err
	}
	return conn.CloseWithError(0, "")
}

func (d *quicDialer) connect(ctx context.Context, addr string) (*quic.Conn, error) {
	remote, err := d.resolver.ResolveUDPAddr(ctx, addr, d.local)
	if err != nil {
		return nil, err
	}
	cfg := d.tlsCfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName, _, err = net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
	}
	network, bind := "udp4", ":0"
	if remote.Addr().Is6() {
		network = "udp6"
	}
	if d.local.IsValid() {
		bind = net.JoinHostPort(d.local.String(), "0")
	}
	packet, err := (&net.ListenConfig{}).ListenPacket(ctx, network, bind)
	if err != nil {
		return nil, fmt.Errorf("QUIC bind %s: %w", bind, err)
	}
	qconn, err := quic.Dial(ctx, packet, net.UDPAddrFromAddrPort(remote), cfg, &quic.Config{
		MaxIdleTimeout:        d.timeout,
		HandshakeIdleTimeout:  d.timeout,
		KeepAlivePeriod:       30 * time.Second,
		MaxIncomingUniStreams: 1,
	})
	if err != nil {
		_ = packet.Close()
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}
	context.AfterFunc(qconn.Context(), func() { _ = packet.Close() })
	return qconn, nil
}

// -----------------------------------------------------------------------
// QUIC Listener
// -----------------------------------------------------------------------

type quicListenerFactory struct {
	opts Options
}

func newQUICListener(opts Options) (Listener, error) {
	return &quicListenerFactory{opts: opts}, nil
}

func (f *quicListenerFactory) Listen(ctx context.Context, addr string) (net.Listener, error) {
	tlsCfg, err := proxyServerTLSConfig(f.opts)
	if err != nil {
		return nil, fmt.Errorf("quic listener TLS: %w", err)
	}
	tlsCfg.NextProtos = []string{quicReceiptProtocol, quicLegacyProtocol}

	config := &quic.Config{
		MaxIdleTimeout:        2 * time.Minute,
		HandshakeIdleTimeout:  10 * time.Second,
		KeepAlivePeriod:       30 * time.Second,
		MaxIncomingStreams:    1,
		MaxIncomingUniStreams: 1,
	}
	var ln *quic.Listener
	if f.opts.ListenerPacket == nil {
		ln, err = quic.ListenAddr(addr, tlsCfg, config)
	} else {
		ln, err = quic.Listen(f.opts.ListenerPacket, tlsCfg, config)
	}
	if err != nil {
		return nil, fmt.Errorf("quic listen %s: %w", addr, err)
	}
	done := make(chan struct{})
	al := &quicAccepter{
		ln:                 ln,
		connCh:             make(chan net.Conn, 64),
		doneCh:             done,
		qconns:             make(map[*quic.Conn]struct{}),
		closeErr:           net.ErrClosed,
		firstStreamTimeout: transportTimeout(f.opts.Timeout),
	}
	go al.acceptLoop(ctx)
	return al, nil
}

type quicAccepter struct {
	ln                 *quic.Listener
	connCh             chan net.Conn
	doneCh             chan struct{}
	mu                 sync.Mutex
	qconns             map[*quic.Conn]struct{}
	terminal           error
	closeOnce          sync.Once
	closeErr           error
	workers            sync.WaitGroup
	firstStreamTimeout time.Duration
}

func (a *quicAccepter) acceptLoop(ctx context.Context) {
	for {
		qconn, err := a.ln.Accept(ctx)
		if err != nil {
			a.shutdown(err)
			return
		}
		a.mu.Lock()
		select {
		case <-a.doneCh:
			a.mu.Unlock()
			_ = qconn.CloseWithError(0, "listener closed")
			return
		default:
		}
		a.qconns[qconn] = struct{}{}
		context.AfterFunc(qconn.Context(), func() { a.removeQUICConn(qconn) })
		a.workers.Add(1)
		a.mu.Unlock()
		go func() {
			defer a.workers.Done()
			a.acceptStream(ctx, qconn)
		}()
	}
}

func (a *quicAccepter) acceptStream(ctx context.Context, qconn *quic.Conn) {
	wait, cancel := context.WithTimeout(ctx, a.firstStreamTimeout)
	stream, err := qconn.AcceptStream(wait)
	cancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			_ = qconn.CloseWithError(1, "initial stream timed out")
		} else {
			_ = qconn.CloseWithError(0, "stream accept stopped")
		}
		return
	}
	conn := &quicConn{stream: stream, conn: qconn}
	select {
	case a.connCh <- conn:
	case <-qconn.Context().Done():
	case <-a.doneCh:
		_ = conn.Close()
	}
}

func (a *quicAccepter) removeQUICConn(conn *quic.Conn) {
	a.mu.Lock()
	delete(a.qconns, conn)
	a.mu.Unlock()
}

func (a *quicAccepter) Accept() (net.Conn, error) {
	select {
	case <-a.doneCh:
		return nil, a.acceptError()
	default:
	}
	select {
	case conn := <-a.connCh:
		select {
		case <-a.doneCh:
			_ = conn.Close()
			return nil, a.acceptError()
		default:
		}
		return conn, nil
	case <-a.doneCh:
		return nil, a.acceptError()
	}
}

func (a *quicAccepter) Close() error {
	return a.shutdown(net.ErrClosed)
}

func (a *quicAccepter) Addr() net.Addr { return a.ln.Addr() }

func (a *quicAccepter) shutdown(cause error) error {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.terminal = cause
		connections := make([]*quic.Conn, 0, len(a.qconns))
		for conn := range a.qconns {
			connections = append(connections, conn)
		}
		a.qconns = make(map[*quic.Conn]struct{})
		close(a.doneCh)
		a.mu.Unlock()
		a.closeErr = a.ln.Close()
		for _, conn := range connections {
			_ = conn.CloseWithError(0, "listener closed")
		}
		a.workers.Wait()
		for {
			select {
			case conn := <-a.connCh:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	return a.closeErr
}

func (a *quicAccepter) acceptError() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.terminal == nil || errors.Is(a.terminal, net.ErrClosed) {
		return net.ErrClosed
	}
	return a.terminal
}
