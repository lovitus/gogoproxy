package socksudp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"goproxy/services/socks5/wire"
	"goproxy/utils"
)

// ErrStaleAssociation indicates that a pooled association was closed before
// the datagram was written and the exchange can be retried on a fresh one.
var ErrStaleAssociation = errors.New("socks5 UDP association closed before write")

var udpReadPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// Association is a client-side SOCKS5 UDP association.
type Association struct {
	control  net.Conn
	packet   net.Conn
	lifetime context.Context
	cancel   context.CancelFunc
	once     sync.Once
	err      error
}

// DialAssociation creates an unauthenticated SOCKS5 UDP association.
func DialAssociation(ctx context.Context, proxyAddr string, timeout time.Duration) (*Association, error) {
	return DialAssociationWithDialer(ctx, proxyAddr, timeout, &net.Dialer{})
}

// DialAssociationWithDialer uses the same egress and DNS policy for both the
// TCP control channel and the connected UDP socket.
func DialAssociationWithDialer(ctx context.Context, proxyAddr string, timeout time.Duration, dialer *net.Dialer) (*Association, error) {
	return DialAssociationAuthWithDialer(ctx, proxyAddr, "", "", timeout, dialer)
}

// DialAssociationAuthWithDialer creates an optionally authenticated SOCKS5 UDP
// association using dialer for both the TCP control connection and UDP relay.
// When dialer.LocalAddr is unset, it pre-binds a local UDP socket matching the
// TCP control local IP so strict RFC 1928 servers (such as goproxy v15.2
// without --udp-compat) receive the actual client UDP address.
func DialAssociationAuthWithDialer(ctx context.Context, proxyAddr, user, pass string, timeout time.Duration, dialer *net.Dialer) (*Association, error) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	control, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 UDP control: %w", err)
	}
	var prebound *net.UDPConn
	defer func() {
		if prebound != nil {
			_ = prebound.Close()
		}
	}()
	if dialer.LocalAddr == nil {
		if local, ok := control.LocalAddr().(*net.TCPAddr); ok && local.IP != nil && !local.IP.IsUnspecified() {
			bindIP := local.IP
			if ip4 := bindIP.To4(); ip4 != nil {
				bindIP = ip4
			}
			lc := net.ListenConfig{Control: dialer.Control}
			if pc, err := lc.ListenPacket(ctx, "udp", net.JoinHostPort(bindIP.String(), "0")); err == nil {
				if udpConn, ok := pc.(*net.UDPConn); ok {
					prebound = udpConn
				} else {
					_ = pc.Close()
				}
			} else {
				utils.Debug("socks5 UDP pre-bind %s: %v", bindIP, err)
			}
		}
	}
	var clientAddr net.Addr
	if prebound != nil {
		clientAddr = prebound.LocalAddr()
	}
	return associateAddr(ctx, control, control.RemoteAddr().String(), user, pass, clientAddr, func(ctx context.Context, relay string) (net.Conn, error) {
		if prebound != nil {
			remote, err := resolveRelayUDPAddr(ctx, dialer.Resolver, relay)
			if err == nil {
				local := prebound.LocalAddr().(*net.UDPAddr)
				sameFamily := (local.IP.To4() != nil) == (remote.IP.To4() != nil)
				if sameFamily {
					conn := prebound
					prebound = nil
					return &peerUDPConn{UDPConn: conn, remote: remote}, nil
				}
			}
			_ = prebound.Close()
			prebound = nil
		}
		return dialer.DialContext(ctx, "udp", relay)
	})
}

func resolveRelayUDPAddr(ctx context.Context, resolver *net.Resolver, relay string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(relay)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses for relay %q", host)
	}
	return &net.UDPAddr{IP: addrs[0].IP, Port: port, Zone: addrs[0].Zone}, nil
}

func dialAssociation(ctx context.Context, proxyAddr string, timeout time.Duration, user, pass string, dial func(context.Context, string, string) (net.Conn, error)) (*Association, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	control, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 UDP control: %w", err)
	}
	return associate(ctx, control, control.RemoteAddr().String(), user, pass, func(ctx context.Context, relay string) (net.Conn, error) {
		return dial(ctx, "udp", relay)
	})
}

func associate(ctx context.Context, control net.Conn, server, user, pass string, dialRelay func(context.Context, string) (net.Conn, error)) (*Association, error) {
	return associateAddr(ctx, control, server, user, pass, nil, dialRelay)
}

func associateAddr(ctx context.Context, control net.Conn, server, user, pass string, clientAddr net.Addr, dialRelay func(context.Context, string) (net.Conn, error)) (*Association, error) {
	fail := func(err error) (*Association, error) {
		_ = control.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := control.SetDeadline(deadline); err != nil {
		return fail(err)
	}
	relay, err := wire.UDPAssociateAddr(control, server, user, pass, clientAddr)
	if err != nil {
		return fail(err)
	}
	packet, err := dialRelay(ctx, relay)
	if err != nil {
		return fail(err)
	}
	if err := control.SetDeadline(time.Time{}); err != nil {
		_ = packet.Close()
		return fail(err)
	}
	if !stop() || ctx.Err() != nil {
		_ = packet.Close()
		return fail(ctx.Err())
	}
	// The handshake deadline ends here. The control connection owns the association.
	lifetime, cancel := context.WithCancel(context.Background())
	a := &Association{control: control, packet: packet, lifetime: lifetime, cancel: cancel}
	go func() {
		// The association ends only when the control connection closes (RFC 1928).
		// Ignore keepalive bytes sent on the control channel (e.g. goproxy v15.2 writes 0x00).
		var b [64]byte
		for {
			if _, err := control.Read(b[:]); err != nil {
				_ = a.Close()
				return
			}
		}
	}()
	return a, nil
}

// WriteTo sends payload to target through the association.
func (a *Association) WriteTo(payload []byte, target string) (int, error) {
	bufPtr := udpPacketPool.Get().(*[]byte)
	packet, err := appendHeader((*bufPtr)[:0], target)
	if err != nil {
		if cap(*bufPtr) <= 4096 {
			udpPacketPool.Put(bufPtr)
		}
		return 0, err
	}
	if len(payload) > maxUDPPayloadSize-len(packet) {
		if cap(packet) <= 4096 {
			*bufPtr = packet[:0]
			udpPacketPool.Put(bufPtr)
		}
		return 0, fmt.Errorf("socks5 UDP payload too large: %d", len(payload))
	}
	packet = append(packet, payload...)
	defer func() {
		if cap(packet) <= 4096 {
			*bufPtr = packet[:0]
			udpPacketPool.Put(bufPtr)
		}
	}()
	n, err := a.packet.Write(packet)
	if err != nil {
		return 0, err
	}
	if n != len(packet) {
		return 0, io.ErrShortWrite
	}
	return len(payload), nil
}

// ReadFrom receives one datagram and returns its source target.
func (a *Association) ReadFrom(payload []byte) (int, string, error) {
	target, body, err := a.readDatagram()
	if err != nil {
		return 0, "", err
	}
	if len(body) > len(payload) {
		return 0, "", io.ErrShortBuffer
	}
	return copy(payload, body), target, nil
}

func (a *Association) readDatagram() (string, []byte, error) {
	bufPtr := udpReadPool.Get().(*[]byte)
	defer udpReadPool.Put(bufPtr)
	packet := *bufPtr
	n, err := a.packet.Read(packet)
	if err != nil {
		return "", nil, err
	}
	target, body, err := SplitDatagram(packet[:n])
	if err != nil {
		return "", nil, err
	}
	return target, append([]byte(nil), body...), nil
}

// Exchange accounts for one payload after a full datagram write to the relay.
// Closing either control channel interrupts the reply read.
func (a *Association) Exchange(ctx context.Context, target string, payload []byte, timeout time.Duration, upstream string) (string, []byte, error) {
	return a.ExchangeRetry(ctx, target, payload, timeout, upstream, nil)
}

// ExchangeRetry reserves an extra upload when another route already wrote the
// datagram. A nil budget uses the original allowance.
func (a *Association) ExchangeRetry(ctx context.Context, target string, payload []byte, timeout time.Duration, upstream string, retryBudget *utils.ByteRateLimiter) (string, []byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close() })
	defer stop()
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if a.lifetime.Err() != nil {
		return "", nil, net.ErrClosed
	}
	// Switching egress can flush the previous traffic report synchronously.
	TrackOutbound(ctx, a.packet, upstream)
	// Close cancels this wait on either control EOF or caller cancellation.
	refund, err := retryBudget.ReserveContext(a.lifetime, len(payload))
	if err != nil {
		if callerErr := ctx.Err(); callerErr != nil {
			return "", nil, callerErr
		}
		return "", nil, net.ErrClosed
	}
	if err := a.SetDeadline(time.Now().Add(timeout)); err != nil {
		refund()
		return "", nil, err
	}
	if err = ctx.Err(); err == nil {
		_, err = a.WriteTo(payload, target)
	}
	if err != nil {
		refund()
		return "", nil, err
	}
	CountUpload(ctx, len(payload))
	return a.readDatagram()
}

// ExchangeCached performs one UDP datagram exchange on a pooled association.
// Caller cancellation interrupts packet I/O via SetDeadline rather than closing
// the association directly; reusable is true only if the exchange succeeded,
// the control channel is still alive, and the deadline was cleared cleanly.
func (a *Association) ExchangeCached(ctx context.Context, target string, payload []byte, timeout time.Duration, upstream string, retryBudget *utils.ByteRateLimiter) (from string, reply []byte, reusable bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", nil, false, err
	}
	if !a.Alive() {
		return "", nil, false, fmt.Errorf("%w: %w", ErrStaleAssociation, net.ErrClosed)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = a.SetDeadline(time.Now())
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

	// Switching egress can flush the previous traffic report synchronously.
	TrackOutbound(ctx, a.packet, upstream)
	refund := func() {}
	if retryBudget != nil {
		waitCtx, cancelWait := context.WithCancel(ctx)
		stopLifetime := context.AfterFunc(a.lifetime, cancelWait)
		var reserveErr error
		refund, reserveErr = retryBudget.ReserveContext(waitCtx, len(payload))
		stopLifetime()
		cancelWait()
		if reserveErr != nil {
			if callerErr := ctx.Err(); callerErr != nil {
				return "", nil, false, callerErr
			}
			return "", nil, false, fmt.Errorf("%w: %w", ErrStaleAssociation, net.ErrClosed)
		}
	}
	if err := a.SetDeadline(time.Now().Add(timeout)); err != nil {
		refund()
		if ctx.Err() == nil && (!a.Alive() || errors.Is(err, net.ErrClosed)) {
			return "", nil, false, fmt.Errorf("%w: %w", ErrStaleAssociation, err)
		}
		return "", nil, false, err
	}
	if err = ctx.Err(); err == nil {
		_, err = a.WriteTo(payload, target)
	}
	if err != nil {
		refund()
		if ctx.Err() == nil && (!a.Alive() || errors.Is(err, net.ErrClosed)) {
			return "", nil, false, fmt.Errorf("%w: %w", ErrStaleAssociation, err)
		}
		return "", nil, false, err
	}
	CountUpload(ctx, len(payload))
	from, reply, err = a.readDatagram()
	waitStop()
	if err != nil {
		return "", nil, false, err
	}
	if ctx.Err() != nil || !a.Alive() {
		return from, reply, false, nil
	}
	return from, reply, true, nil
}

func (a *Association) SetDeadline(deadline time.Time) error {
	return a.packet.SetDeadline(deadline)
}

func (a *Association) SetReadDeadline(t time.Time) error  { return a.packet.SetReadDeadline(t) }
func (a *Association) SetWriteDeadline(t time.Time) error { return a.packet.SetWriteDeadline(t) }
func (a *Association) LocalAddr() net.Addr                { return a.packet.LocalAddr() }
func (a *Association) RemoteAddr() net.Addr               { return a.packet.RemoteAddr() }
func (a *Association) Alive() bool                        { return a != nil && a.lifetime.Err() == nil }

func (a *Association) Close() error {
	a.once.Do(func() {
		a.cancel()
		a.err = errors.Join(a.packet.Close(), a.control.Close())
	})
	return a.err
}
