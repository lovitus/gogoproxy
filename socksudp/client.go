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
	return dialAssociation(ctx, proxyAddr, timeout, "", "", dialer.DialContext)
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
	relay, err := wire.UDPAssociate(control, server, user, pass)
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
		// The association ends when the control connection closes (RFC 1928).
		var b [1]byte
		_, _ = control.Read(b[:])
		_ = a.Close()
	}()
	return a, nil
}

// WriteTo sends payload to target through the association.
func (a *Association) WriteTo(payload []byte, target string) (int, error) {
	header, err := BuildHeader(target)
	if err != nil {
		return 0, err
	}
	if len(payload) > maxUDPPayloadSize-len(header) {
		return 0, fmt.Errorf("socks5 UDP payload too large: %d", len(payload))
	}
	packet := make([]byte, 0, len(header)+len(payload))
	packet = append(packet, header...)
	packet = append(packet, payload...)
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
	packet := make([]byte, 65535)
	n, err := a.packet.Read(packet)
	if err != nil {
		return "", nil, err
	}
	return SplitDatagram(packet[:n])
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

func (a *Association) SetDeadline(deadline time.Time) error {
	return a.packet.SetDeadline(deadline)
}

func (a *Association) SetReadDeadline(t time.Time) error  { return a.packet.SetReadDeadline(t) }
func (a *Association) SetWriteDeadline(t time.Time) error { return a.packet.SetWriteDeadline(t) }
func (a *Association) LocalAddr() net.Addr                { return a.packet.LocalAddr() }

func (a *Association) Close() error {
	a.once.Do(func() {
		a.cancel()
		a.err = errors.Join(a.packet.Close(), a.control.Close())
	})
	return a.err
}
