// Package socksudp implements the SOCKS5 UDP relay framing and association lifecycle.
package socksudp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"goproxy/utils"
)

// ExchangeFunc forwards one unwrapped SOCKS5 UDP datagram and returns a response.
type ExchangeFunc func(context.Context, string, []byte) (string, []byte, error)

// WithTotalRate charges both payloads to the same budget as the service's TCP streams.
func (forward ExchangeFunc) WithTotalRate(total *utils.ByteRateLimiter) ExchangeFunc {
	if total == nil {
		return forward
	}
	return func(ctx context.Context, target string, payload []byte) (string, []byte, error) {
		if err := total.WaitContext(ctx, len(payload)); err != nil {
			return "", nil, err
		}
		from, reply, err := forward(ctx, target, payload)
		if err != nil {
			return "", nil, err
		}
		if err := total.WaitContext(ctx, len(reply)); err != nil {
			return "", nil, err
		}
		return from, reply, nil
	}
}

type association struct {
	clientIP string
	udpAddr  string
	relayIP  netip.Addr
	exchange ExchangeFunc
	traffic  Traffic
	ctx      context.Context
	cancel   context.CancelFunc
	active   atomic.Bool
	last     time.Time // protected by Relay.mu, along with inFlight and udpAddr
	inFlight int
	sendMu   sync.Mutex
}

// Relay owns one UDP socket which can be shared by multiple TCP associations.
type Relay struct {
	conn          net.PacketConn
	compat        bool
	exchangeSlots *ExchangeSlots
	closeOnce     sync.Once
	closeErr      error

	mu     sync.Mutex
	nextID uint64
	assocs map[uint64]*association
	closed bool
}

const (
	defaultMaxConcurrentExchanges = 256
	maxUDPPayloadSize             = 65507
)

// ExchangeSlots bounds concurrent packet work. One source with a blocked
// upstream or a slow bandwidth allowance cannot occupy the final worker.
type ExchangeSlots struct {
	mu       sync.Mutex
	capacity int
	active   int
	owners   map[string]int
}

func NewExchangeSlots(capacity int) *ExchangeSlots {
	return &ExchangeSlots{capacity: max(1, capacity), owners: make(map[string]int)}
}

func (s *ExchangeSlots) TryAcquire(user string, peer net.Addr) (release func(), ok bool) {
	key := "user:" + user
	if user == "" {
		key = "ip:" + addrIP(peer)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.capacity || s.owners[key] >= max(1, s.capacity-1) {
		return nil, false
	}
	s.owners[key]++
	s.active++
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.active--
		s.owners[key]--
		if s.owners[key] == 0 {
			delete(s.owners, key)
		}
	}), true
}

func Listen(addr string, compat bool) (*Relay, error) {
	conn, err := utils.ListenUDPPackets(context.Background(), addr, false)
	if err != nil {
		return nil, err
	}
	return newRelay(conn, compat, defaultMaxConcurrentExchanges), nil
}

// ListenForControl binds a dedicated relay to the interface used by the control connection.
func ListenForControl(local net.Addr, compat bool) (*Relay, error) {
	ap, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return nil, fmt.Errorf("SOCKS UDP control address: %w", err)
	}
	return Listen(netip.AddrPortFrom(ap.Addr().Unmap(), 0).String(), compat)
}

func newRelay(conn net.PacketConn, compat bool, maxConcurrent int) *Relay {
	return &Relay{
		conn:          conn,
		compat:        compat,
		exchangeSlots: NewExchangeSlots(maxConcurrent),
		assocs:        make(map[uint64]*association),
	}
}

func (r *Relay) Addr() net.Addr { return r.conn.LocalAddr() }

func (r *Relay) Close() error {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		assocs := r.assocs
		r.assocs = make(map[uint64]*association)
		for _, a := range assocs {
			a.active.Store(false)
			a.cancel()
		}
		r.mu.Unlock()
		r.closeErr = r.conn.Close()
		for _, a := range assocs {
			a.sendMu.Lock()
			a.sendMu.Unlock()
		}
	})
	return r.closeErr
}

// Register attaches a TCP control peer to this relay. expectedUDPAddr is the
// address supplied in UDP ASSOCIATE; its port disambiguates clients behind one IP.
func (r *Relay) Register(clientAddr net.Addr, expectedUDPAddr string, exchange ExchangeFunc) uint64 {
	return r.RegisterWithTraffic(clientAddr, expectedUDPAddr, exchange, Traffic{})
}

func (r *Relay) RegisterWithTraffic(clientAddr net.Addr, expectedUDPAddr string, exchange ExchangeFunc, traffic Traffic) uint64 {
	return r.register(clientAddr, expectedUDPAddr, netip.Addr{}, exchange, traffic)
}

// Associate records the UDP endpoint advertised on this TCP control connection.
func (r *Relay) Associate(control net.Conn, expectedUDPAddr string, exchange ExchangeFunc, traffic Traffic) (uint64, *net.UDPAddr) {
	bound := r.Addr().(*net.UDPAddr).AddrPort()
	ip := bound.Addr().Unmap()
	if r.compat || ip.IsUnspecified() {
		if entry, err := netip.ParseAddrPort(control.LocalAddr().String()); err == nil {
			ip = entry.Addr().Unmap()
		}
	}
	endpoint := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, bound.Port()))
	return r.register(control.RemoteAddr(), expectedUDPAddr, relayIngressIP(ip), exchange, traffic), endpoint
}

// A wildcard has no known ingress. Packet information identifies link-local zones by index.
func relayIngressIP(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return netip.Addr{}
	}
	if zone := ip.Zone(); zone != "" {
		if _, err := strconv.Atoi(zone); err != nil {
			if iface, err := net.InterfaceByName(zone); err == nil {
				return ip.WithZone(strconv.Itoa(iface.Index))
			}
		}
	}
	return ip
}

func (r *Relay) register(clientAddr net.Addr, expectedUDPAddr string, relayIP netip.Addr, exchange ExchangeFunc, traffic Traffic) uint64 {
	clientIP := addrIP(clientAddr)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || exchange == nil {
		return 0
	}
	r.nextID++
	if r.nextID == 0 {
		r.nextID++
	}
	associationCtx, cancel := context.WithCancel(context.Background())
	a := &association{clientIP: clientIP, relayIP: relayIP, exchange: exchange, traffic: traffic, ctx: associationCtx, cancel: cancel}
	a.active.Store(true)
	if _, port, err := net.SplitHostPort(expectedUDPAddr); err == nil && port != "0" {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n <= 65535 {
			a.udpAddr = net.JoinHostPort(clientIP, port)
		}
	}
	a.last = time.Now()
	r.assocs[r.nextID] = a
	return r.nextID
}

func (r *Relay) Unregister(id uint64) {
	r.mu.Lock()
	a := r.assocs[id]
	delete(r.assocs, id)
	if a != nil {
		a.active.Store(false)
		a.cancel()
	}
	r.mu.Unlock()
	if a != nil {
		a.sendMu.Lock()
		a.sendMu.Unlock()
	}
}

func (r *Relay) LastActive(id uint64) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.assocs[id]
	if !ok {
		return time.Time{}, false
	}
	return a.last, true
}

// WaitControl keeps the association alive until its TCP control connection closes,
// the context is canceled, or the association is idle.
func (r *Relay) WaitControl(ctx context.Context, conn net.Conn, id uint64, idle time.Duration) {
	if idle <= 0 {
		idle = 2 * time.Minute
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
		_ = conn.SetReadDeadline(time.Time{})
	}()
	var one [1]byte
	for ctx.Err() == nil {
		r.mu.Lock()
		a := r.assocs[id]
		if a == nil || !a.active.Load() {
			r.mu.Unlock()
			return
		}
		wait := min(time.Second, idle)
		if a.inFlight == 0 {
			wait = min(wait, time.Until(a.last.Add(idle)))
			if wait <= 0 {
				// Expire under the same lock that admits the next datagram.
				a.active.Store(false)
				r.mu.Unlock()
				return
			}
		}
		r.mu.Unlock()
		if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil || ctx.Err() != nil {
			return
		}
		_, err := conn.Read(one[:])
		if err == nil {
			continue
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		return
	}
}

// Serve dispatches packets to the association identified by source address.
func (r *Relay) Serve(ctx context.Context) error {
	var workers sync.WaitGroup
	defer workers.Wait()
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		if err := r.conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return err
		}
		n, clientAddr, err := r.conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		target, payload, err := SplitDatagram(buf[:n])
		if err != nil {
			continue
		}
		var ingress netip.Addr
		if path, ok := clientAddr.(utils.UDPPacketAddr); ok {
			ingress = relayIngressIP(path.Local.Addr())
		}
		r.mu.Lock()
		a := r.selectAssociationLocked(clientAddr, ingress)
		if a == nil {
			r.mu.Unlock()
			continue
		}
		release, ok := r.exchangeSlots.TryAcquire(a.traffic.Username, clientAddr)
		if !ok {
			r.mu.Unlock()
			continue
		}
		a.udpAddr = clientAddr.String()
		a.inFlight++
		a.last = time.Now()
		r.mu.Unlock()
		payload = append([]byte(nil), payload...)
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer release()
			r.exchange(ctx, a, clientAddr, target, payload)
			r.mu.Lock()
			a.inFlight--
			a.last = time.Now()
			r.mu.Unlock()
		}()
	}
	return nil
}

func (r *Relay) selectAssociationLocked(clientAddr net.Addr, ingress netip.Addr) *association {
	key := clientAddr.String()
	ip := addrIP(clientAddr)
	var exact, candidate *association
	ambiguous := false
	for _, a := range r.assocs {
		if !a.active.Load() || a.clientIP != ip {
			continue
		}
		if ingress.IsValid() && a.relayIP.IsValid() && a.relayIP != ingress {
			continue
		}
		switch {
		case a.udpAddr == key:
			if exact != nil {
				return nil
			}
			exact = a
		case a.udpAddr == "" || r.compat:
			ambiguous = candidate != nil
			candidate = a
		}
	}
	if exact != nil {
		return exact
	}
	if ambiguous {
		return nil
	}
	return candidate
}

func (r *Relay) exchange(ctx context.Context, a *association, clientAddr net.Addr, target string, payload []byte) {
	if a == nil || !a.active.Load() || a.exchange == nil {
		return
	}
	exchangeCtx, cancel := context.WithCancel(ctx)
	stopAssociationCancel := context.AfterFunc(a.ctx, cancel)
	defer func() {
		stopAssociationCancel()
		cancel()
	}()
	if a.ctx.Err() != nil || exchangeCtx.Err() != nil {
		return
	}
	local := r.conn.LocalAddr()
	if path, ok := clientAddr.(utils.UDPPacketAddr); ok && a.traffic.URL != "" {
		local = path.LocalAddr()
	}
	exchangeCtx, finish := a.traffic.Begin(exchangeCtx, clientAddr, local, target)
	delivered := 0
	defer func() { finish(delivered) }()
	responseTarget, response, err := a.exchange(exchangeCtx, target, payload)
	if err != nil {
		return
	}
	header, err := BuildHeader(responseTarget)
	if err != nil {
		return
	}
	if len(header)+len(response) > maxUDPPayloadSize {
		return
	}
	packet := make([]byte, 0, len(header)+len(response))
	packet = append(packet, header...)
	packet = append(packet, response...)
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if exchangeCtx.Err() != nil || !a.active.Load() {
		return
	}
	if err := r.conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return
	}
	if n, err := r.conn.WriteTo(packet, clientAddr); err == nil && n == len(packet) {
		delivered = len(response)
	}
}

func addrIP(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

// SplitDatagram validates and unwraps an RFC 1928 UDP request or response.
func SplitDatagram(data []byte) (string, []byte, error) {
	if len(data) < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
		return "", nil, fmt.Errorf("invalid socks5 UDP datagram")
	}
	off := 4
	var host string
	switch data[3] {
	case 0x01:
		if len(data) < off+4+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = net.IP(data[off : off+4]).String()
		off += 4
	case 0x04:
		if len(data) < off+16+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = net.IP(data[off : off+16]).String()
		off += 16
	case 0x03:
		if len(data) < off+1 {
			return "", nil, io.ErrUnexpectedEOF
		}
		length := int(data[off])
		off++
		if length == 0 || len(data) < off+length+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host = string(data[off : off+length])
		off += length
	default:
		return "", nil, fmt.Errorf("unsupported socks5 UDP address type %d", data[3])
	}
	port := binary.BigEndian.Uint16(data[off : off+2])
	if port == 0 {
		return "", nil, fmt.Errorf("invalid socks5 UDP target port 0")
	}
	off += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), data[off:], nil
}

// BuildHeader creates an RFC 1928 UDP header for target.
func BuildHeader(target string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP target port %q", portText)
	}
	header := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			header = append(header, 0x01)
			header = append(header, ip4...)
		} else {
			header = append(header, 0x04)
			header = append(header, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid UDP target host length")
		}
		header = append(header, 0x03, byte(len(host)))
		header = append(header, host...)
	}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	return append(header, portBytes...), nil
}
