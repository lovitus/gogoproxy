package tunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/xtaci/smux"
	"goproxy/p2p"
	"goproxy/utils"
)

// Keep the native 40-hex-digit flow ID. Supporting peers recognize "smux"
// in hex, a 96-bit session nonce, and an eight-digit smux stream number.
// Zero denotes the first exchange. This is correlation, not authentication.
const pairedIDPrefix = "736d7578"
const pairedAddressPrefix = "smux/"

var errNativeHandoff = errors.New("native direct stream is still awaiting handoff to another target")

type directPeers struct {
	ctx          context.Context
	mu           sync.Mutex
	slots        map[directPeerKey]*directPeer
	controlTails map[string]*controlTurn
	workers      sync.WaitGroup
}

type controlTurn struct {
	done    chan struct{}
	discard bool
}

// queueControl reserves a client's next handoff for this server ID before
// another decoded header from the same registration can overtake it.
func (p *directPeers) queueControl(serverID string) (<-chan struct{}, func()) {
	p.mu.Lock()
	if p.controlTails == nil {
		p.controlTails = make(map[string]*controlTurn)
	}
	var previous <-chan struct{}
	if tail := p.controlTails[serverID]; tail != nil {
		previous = tail.done
	}
	turn := &controlTurn{done: make(chan struct{})}
	p.controlTails[serverID] = turn
	p.mu.Unlock()
	return previous, func() {
		p.mu.Lock()
		var stale *directLink
		if turn.discard {
			stale = p.detachNativeLocked(directPeerKey{peer: serverID})
		}
		if p.controlTails[serverID] == turn {
			delete(p.controlTails, serverID)
		}
		close(turn.done)
		p.mu.Unlock()
		if stale != nil {
			stale.retire()
		}
	}
}

func (p *directPeers) detachNativeLocked(key directPeerKey) *directLink {
	slot := p.slots[key]
	if slot == nil || slot.link == nil || slot.link.token != "" {
		return nil
	}
	delete(p.slots, key)
	return slot.link
}

// Place the invalidation after earlier admissions for each affected ID.
// A slow handoff for one mapping must not hold the header pipeline hostage.
func (p *directPeers) discardNative(serverID string) {
	p.mu.Lock()
	var stale []*directLink
	if serverID != "" {
		if tail := p.controlTails[serverID]; tail != nil {
			tail.discard = true
		} else if link := p.detachNativeLocked(directPeerKey{peer: serverID}); link != nil {
			stale = append(stale, link)
		}
	} else {
		for _, tail := range p.controlTails {
			tail.discard = true
		}
		for key := range p.slots {
			if p.controlTails[key.peer] == nil {
				if link := p.detachNativeLocked(key); link != nil {
					stale = append(stale, link)
				}
			}
		}
	}
	p.mu.Unlock()
	for _, link := range stale {
		p.workers.Go(link.retire)
	}
}

type directPeerKey struct {
	peer   string
	target string // set only for a destination-specific native session
}

type directPeer struct {
	key     directPeerKey
	opening chan struct{}
	link    *directLink
}

// Serialize only the rendezvous for a peer. Once the stream has been paired,
// both directions of the application connection run outside this gate.
func (p *directPeers) acquire(ctx context.Context, key directPeerKey) (*directPeer, error) {
	for {
		p.mu.Lock()
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if p.slots == nil {
			p.slots = make(map[directPeerKey]*directPeer)
		}
		slot := p.slots[key]
		if slot == nil {
			slot = &directPeer{key: key}
			p.slots[key] = slot
		}
		if slot.opening == nil {
			slot.opening = make(chan struct{})
			p.mu.Unlock()
			return slot, nil
		}
		ready := slot.opening
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ready:
		}
	}
}

func (p *directPeers) release(slot *directPeer, next *directLink) {
	p.mu.Lock()
	old := slot.link
	if next != nil && next.IsClosed() {
		next = nil
	}
	slot.link = next
	close(slot.opening)
	slot.opening = nil
	if next == nil {
		delete(p.slots, slot.key)
	}
	p.mu.Unlock()
	if old != nil && old != next {
		old.retire()
	}
}

type directLink struct {
	*p2p.MuxSession
	registration *smux.Session // server-side control registration used for anonymous handoffs
	token        string        // empty for an unextended v15.2 peer
	incoming     chan *smux.Stream
	stopIncoming chan struct{}
	nextStream   uint32 // next correlated stream in this generation
	mu           sync.Mutex
	active       int // live streams plus allocations doing control or data I/O
	retired      bool
	nativeTarget string
	unconfirmed  int
	handedOff    chan struct{}
}

func (p *directPeers) track(key directPeerKey, session *p2p.MuxSession, token string, receive bool) *directLink {
	link := &directLink{MuxSession: session, token: token}
	if receive {
		link.incoming = make(chan *smux.Stream)
		link.stopIncoming = make(chan struct{})
		p.workers.Go(func() {
			defer close(link.incoming)
			for {
				stream, err := session.AcceptStream()
				if err != nil {
					_ = session.Close()
					return
				}
				select {
				case link.incoming <- stream:
				case <-link.stopIncoming:
					_ = stream.Close()
				case <-session.CloseChan():
					_ = stream.Close()
					return
				}
			}
		})
	}
	p.workers.Go(func() {
		select {
		case <-p.ctx.Done():
		case <-session.CloseChan():
		}
		_ = session.Close()
		p.mu.Lock()
		if slot := p.slots[key]; slot != nil && slot.opening == nil && slot.link == link {
			delete(p.slots, key)
		}
		p.mu.Unlock()
	})
	return link
}

func (l *directLink) retire() {
	l.mu.Lock()
	if !l.retired && l.stopIncoming != nil {
		close(l.stopIncoming)
	}
	l.retired = true
	if l.handedOff != nil {
		close(l.handedOff)
		l.handedOff = nil
	}
	idle := l.active == 0
	l.mu.Unlock()
	if idle {
		_ = l.Close()
	}
}

type directStream struct {
	net.Conn
	link        *directLink
	nativeReuse bool
	handoff     sync.Once
	once        sync.Once
}

func (l *directLink) reserveHandoff(target string) (<-chan struct{}, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired {
		return nil, errNativeHandoff
	}
	if l.unconfirmed != 0 && l.nativeTarget != target {
		return l.handedOff, nil
	}
	l.active++
	return nil, nil
}

func (l *directLink) releaseRef() {
	l.mu.Lock()
	l.active--
	last := l.active == 0 && l.retired
	l.mu.Unlock()
	if last {
		_ = l.Close()
	}
}

func (l *directLink) stream(s *smux.Stream, nativeTarget string) *directStream {
	l.mu.Lock()
	l.active++
	if nativeTarget != "" {
		if l.unconfirmed == 0 {
			l.handedOff = make(chan struct{})
		}
		l.nativeTarget = nativeTarget
		l.unconfirmed++
	}
	l.mu.Unlock()
	return &directStream{Conn: s, link: l, nativeReuse: nativeTarget != ""}
}

func (s *directStream) finishHandoff(observed bool) {
	if s.nativeReuse {
		s.handoff.Do(func() {
			l := s.link
			l.mu.Lock()
			l.unconfirmed--
			// A locally abandoned stream may still be queued at the peer.
			// Keep established siblings alive but admit no more handoffs.
			if !observed {
				l.retired = true
			}
			if (l.retired || l.unconfirmed == 0) && l.handedOff != nil {
				close(l.handedOff)
				l.handedOff = nil
			}
			l.mu.Unlock()
		})
	}
}

func (s *directStream) CloseWrite() error { return utils.CloseWrite(s.Conn) }

func (s *directStream) Read(buf []byte) (int, error) {
	n, err := s.Conn.Read(buf)
	if n > 0 {
		s.finishHandoff(true)
	} else if errors.Is(err, io.EOF) {
		// A stream FIN or session EOF is not an application handoff.
		s.finishHandoff(false)
	}
	return n, err
}

func (s *directStream) Close() error {
	s.once.Do(func() {
		s.finishHandoff(false)
		_ = s.Conn.Close()
		s.link.releaseRef()
	})
	return nil
}

func openMuxStream(ctx context.Context, session *smux.Session, workers *sync.WaitGroup) (*smux.Stream, error) {
	type result struct {
		stream *smux.Stream
		err    error
	}
	opened := make(chan result)
	workers.Go(func() {
		stream, err := session.OpenStream()
		select {
		case opened <- result{stream, err}:
		case <-ctx.Done():
			if stream != nil {
				_ = stream.Close()
			}
		}
	})
	select {
	case r := <-opened:
		return r.stream, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func directTarget(udp bool, address string) string {
	if udp {
		return "p2u:" + address
	}
	return "p2t:" + address
}

type directAdmission struct {
	slot *directPeer
	pool *bridgePool
	link *directLink // holds a setup reference if reusing a data session
}

func (s *Server) endedAutoRegistration(link *directLink, openErr error) bool {
	if !s.autoServerID || link == nil || link.registration == nil {
		return false
	}
	return link.registration.IsClosed() || terminalMuxOpenError(openErr)
}

func (s *Server) acquireDirect(ctx context.Context, pool *bridgePool, peer, target string) (directAdmission, error) {
	key := directPeerKey{peer: peer}
	dest := directPeerKey{peer: peer, target: target}
	routePool := s.nativeRoutes[dest]
	if routePool != nil {
		s.peers.mu.Lock()
		if s.peers.slots[dest] != nil {
			key, pool = dest, routePool
		}
		s.peers.mu.Unlock()
	}
	for {
		slot, err := s.peers.acquire(ctx, key)
		if err != nil {
			return directAdmission{}, err
		}
		l := slot.link
		admission := directAdmission{slot: slot, pool: pool}
		if l == nil || l.IsClosed() || s.endedAutoRegistration(l, nil) {
			return admission, nil
		}
		pending, err := l.reserveHandoff(target)
		if pending == nil && err == nil {
			admission.link = l
			return admission, nil
		}
		s.peers.release(slot, l)
		// Native handlers for one server ID share an anonymous AcceptStream
		// queue. A silent origin can have read the request while the server
		// still has exactly the same evidence as for a stream waiting in it.
		if key != dest && routePool != nil {
			key, pool = dest, routePool
			continue
		}
		if err != nil || !s.cfg.P2POnly {
			return directAdmission{}, errNativeHandoff
		}
		// A silent origin must not block new streams to its own destination.
		var registrationDone <-chan struct{}
		if s.autoServerID && l.registration != nil {
			registrationDone = l.registration.CloseChan()
		}
		select {
		case <-pending:
		case <-l.CloseChan():
		case <-registrationDone:
		case <-ctx.Done():
			return directAdmission{}, ctx.Err()
		}
	}
}

func (s *Server) tryP2PConn(parent context.Context, pool *bridgePool, proto string, route utils.TunnelRoute) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, s.timeout())
	defer cancel()
	target := directTarget(proto == "udp", route.TargetAddr)
	admission, err := s.acquireDirect(ctx, pool, route.ClientKey, target)
	if err != nil {
		return nil, err
	}
	slot, pool, link := admission.slot, admission.pool, admission.link
	defer func() { s.peers.release(slot, link) }()
	if link != nil {
		// stream takes its own reference before this setup reference is released.
		defer link.releaseRef()
	}
	var control *smux.Stream
	var registration *smux.Session
	if link != nil && link.registration != nil {
		// Replacing or rotating the registration also changes the control queue.
		// Keep the old data streams alive, but never put an anonymous SYN on
		// their session on the strength of a header sent on a new registration.
		registration = link.registration
		control, err = openMuxStream(ctx, registration, pool.workers)
		if err != nil {
			link.retire()
			if ctx.Err() != nil || !s.endedAutoRegistration(link, err) {
				return nil, err
			}
			link = nil
		}
	}
	mapping := pool.directMapping.Load()
	if link == nil && (mapping != nil || s.endedAutoRegistration(slot.link, err)) {
		// The old anonymous queue may still serve live streams. Even a failed
		// discovery may have completed at the peer, so give every subsequent
		// full discovery a fresh mapping until a data session can be reused.
		link = slot.link
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		mapping, err = pool.replaceNativeMapping()
		if err != nil {
			return nil, err
		}
		link = nil
		defer func() {
			if link == nil {
				mapping.stop()
				return
			}
			dataDone := link.CloseChan()
			s.peers.workers.Go(func() {
				select {
				case <-dataDone:
					mapping.stop()
				case <-mapping.pool.lifetime.Done():
				}
			})
		}()
	}
	if mapping != nil {
		pool = mapping.pool
	}
	if control == nil {
		control, registration, err = pool.openRegistered(ctx)
		if err != nil {
			return nil, err
		}
	}
	defer control.Close()
	deadline, _ := ctx.Deadline()
	_ = control.SetDeadline(deadline)
	if link == nil {
		id, err := newTunnelID()
		if err != nil {
			return nil, err
		}
		token := pairedIDPrefix + id[:24]
		if s.autoServerID && mapping == nil {
			// Remember the exposed ID even if setup fails or the data session
			// disappears before we next inspect its control registration.
			pool.directMapping.Store(&nativeMapping{pool: pool})
		}
		if err := writeFields(control, nil, token+"00000000", target, pool.serverID); err != nil {
			return nil, err
		}
		session, first, paired, err := s.direct.establish(ctx, control, control, true, true, s.timeout())
		if err != nil {
			return nil, err
		}
		if paired {
			registration = nil
		} else {
			token = ""
		}
		link = s.peers.track(slot.key, session, token, false)
		link.registration = registration
		// The ping/pong on the first stream binds it to this discovery.
		return link.stream(first, ""), nil
	}

	var id, nativeTarget string
	if link.token == "" {
		id, err = newTunnelID()
		if err != nil {
			return nil, err
		}
		// A native peer uses its next accepted stream for this destination.
		// An unsuccessful control write must not leave a stream in that queue.
		if err := writeFields(control, nil, id, target, pool.serverID); err != nil {
			link.retire()
			return nil, err
		}
		nativeTarget = target
	}
	stream, err := openMuxStream(ctx, link.Session, &s.peers.workers)
	if err != nil {
		link.retire()
		if link.token != "" {
			link = nil
		}
		return nil, err
	}
	if link.token != "" {
		id = fmt.Sprintf("%s%08x", link.token, stream.ID())
		err = writeFields(control, nil, id, target, pool.serverID)
		if err == nil {
			var ack string
			ack, err = readField(control)
			if err == nil && ack != id {
				err = errors.New("direct peer acknowledged a different stream")
			}
		}
		if err != nil {
			_ = stream.Close()
			link = nil
			return nil, err
		}
	}
	return link.stream(stream, nativeTarget), nil
}

func (c *Client) acceptDirect(parent context.Context, control *smux.Stream, br *bufio.Reader, h streamHeader) (net.Conn, string, error) {
	ctx, cancel := context.WithTimeout(parent, c.timeout())
	defer cancel()
	key := directPeerKey{peer: h.serverID}
	// Even a queued request whose deadline expired must account for its
	// unclaimed data stream before we give the next request its turn.
	slot, err := c.peers.acquire(c.peers.ctx, key)
	if err != nil {
		return nil, "", err
	}
	link := slot.link
	defer func() { c.peers.release(slot, link) }()
	var token string
	var sid uint64
	paired := false
	if len(h.id) == 40 && strings.HasPrefix(h.id, pairedIDPrefix) {
		token = h.id[:32]
		sid, err = strconv.ParseUint(h.id[32:], 16, 32)
		if err != nil {
			return nil, "", errors.New("invalid direct stream identifier")
		}
		paired = true
	}
	deadline, _ := ctx.Deadline()
	err = ctx.Err()
	if err == nil {
		err = control.SetDeadline(deadline)
	}
	if err != nil {
		if link != nil && ((!paired && link.token == "") || (paired && token == link.token && sid != 0 && uint32(sid) == link.nextStream)) {
			link = nil
		}
		return nil, "", err
	}
	if paired && sid != 0 {
		if link == nil || link.token != token || link.IsClosed() {
			return nil, "", errors.New("unknown direct stream generation")
		}
		if uint32(sid) != link.nextStream {
			return nil, "", errors.New("unexpected direct stream number")
		}
		select {
		case stream := <-link.incoming:
			if stream == nil {
				return nil, "", net.ErrClosed
			}
			if stream.ID() != uint32(sid) {
				_ = stream.Close()
				link = nil
				return nil, "", errors.New("direct stream does not match its control header")
			}
			link.nextStream += 2
			if err := writeFields(control, nil, h.id); err != nil {
				_ = stream.Close()
				link = nil
				return nil, "", err
			}
			return link.stream(stream, ""), "", nil
		case <-ctx.Done():
			link = nil
			return nil, "", ctx.Err()
		}
	}
	if paired && link != nil && link.token == token && !link.IsClosed() {
		return nil, "", errors.New("duplicate direct session handshake")
	}
	if !paired {
		// A mapped address starts a new exchange, even when a data SYN on
		// the old session arrived first. Only the peer's FIN establishes
		// that this header will carry no discovery bytes.
		lead, err := br.Peek(1)
		if err != nil {
			if link == nil || link.token != "" || link.IsClosed() {
				return nil, "", err
			}
			if err != io.EOF {
				link = nil
				return nil, "", err
			}
			if c.cfg.SessionCount > 1 {
				link = nil
				return nil, "", errNativeHandoff
			}
			select {
			case stream := <-link.incoming:
				if stream == nil {
					link = nil
					return nil, "", net.ErrClosed
				}
				if err := ctx.Err(); err != nil {
					_ = stream.Close()
					link = nil
					return nil, "", err
				}
				return link.stream(stream, ""), "", nil
			case <-ctx.Done():
				link = nil
				return nil, "", ctx.Err()
			}
		}
		if lead[0] == 'P' {
			line, err := br.ReadSlice('\n')
			return nil, strings.TrimSpace(string(line)), err
		}
		token = ""
	}
	// A new discovery replaces the old generation even if the handshake
	// fails. Existing application streams retain their own references.
	link = nil
	session, first, _, err := c.direct.establish(ctx, control, br, false, paired, c.timeout())
	if err != nil {
		return nil, "", fmt.Errorf("establish direct session: %w", err)
	}
	link = c.peers.track(key, session, token, true)
	link.nextStream = first.ID() + 2
	stream := link.stream(first, "")
	if !paired && c.cfg.SessionCount > 1 {
		// This first stream is bound by the discovery on this very control.
		// Later anonymous streams have no ordering across registrations.
		link.retire()
		link = nil
	}
	return stream, "", nil
}
