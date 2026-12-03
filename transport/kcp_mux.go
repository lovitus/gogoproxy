package transport

import (
	"context"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

func kcpMuxConfig(settings KCPConfig) *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 1
	cfg.MaxStreamBuffer = 2 << 20
	if settings.KeepAlive > 0 {
		cfg.KeepAliveInterval = time.Duration(settings.KeepAlive) * time.Second
		cfg.KeepAliveTimeout = max(cfg.KeepAliveTimeout, 3*cfg.KeepAliveInterval)
	}
	return cfg
}

// KCPSessionPool reuses the UDP connection for streams with the same peer,
// source address, key and transport settings. The zero value is ready for use.
type KCPSessionPool struct {
	mu        sync.Mutex
	closeOnce sync.Once
	opening   sync.WaitGroup
	routes    map[kcpRoute]*kcpEntry
	retired   map[*kcpEntry]struct{}
	closed    bool
}

type kcpEntry struct {
	session *smux.Session
	users   int
	idle    *time.Timer
}

func (p *KCPSessionPool) acquire(ctx context.Context, route kcpRoute) (*kcpEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e := p.routes[route]
	if e == nil || e.session.IsClosed() {
		if e != nil && e.idle != nil {
			e.idle.Stop()
		}
		// DNS has already completed. Only local socket setup happens here.
		session, err := route.connect(ctx)
		if err != nil {
			return nil, err
		}
		if p.routes == nil {
			p.routes = make(map[kcpRoute]*kcpEntry)
		}
		e = &kcpEntry{session: session}
		p.routes[route] = e
	}
	if e.idle != nil {
		e.idle.Stop()
		e.idle = nil
	}
	e.users++
	p.opening.Add(1)
	return e, nil
}

func (p *KCPSessionPool) open(ctx context.Context, route kcpRoute) (net.Conn, error) {
	e, err := p.acquire(ctx, route)
	if err != nil {
		return nil, err
	}
	type result struct {
		stream *smux.Stream
		err    error
	}
	ready := make(chan result)
	go func() {
		defer p.opening.Done()
		stream, err := e.session.OpenStream()
		select {
		case ready <- result{stream, err}:
		case <-ctx.Done():
			if stream != nil {
				_ = stream.Close()
			}
			p.release(route, e, err != nil)
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ready:
		if res.err != nil {
			p.release(route, e, true)
			return nil, res.err
		}
		c := &kcpClientStream{Stream: res.stream, release: func() { p.release(route, e, false) }}
		if err := ctx.Err(); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
}

func (p *KCPSessionPool) release(route kcpRoute, e *kcpEntry, failed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e.users--
	if p.closed {
		return
	}
	if p.routes[route] != e {
		if e.users == 0 {
			delete(p.retired, e)
			_ = e.session.Close()
		}
		return
	}
	if failed || e.session.IsClosed() {
		delete(p.routes, route)
		if e.users == 0 || e.session.IsClosed() {
			_ = e.session.Close()
		} else {
			// An open can fail (e.g. smux.ErrGoAway) while existing
			// streams still work. Retire it when the last user finishes.
			if p.retired == nil {
				p.retired = make(map[*kcpEntry]struct{})
			}
			p.retired[e] = struct{}{}
		}
		return
	}
	if e.users == 0 {
		var timer *time.Timer
		timer = time.AfterFunc(time.Minute, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.routes[route] == e && e.idle == timer {
				delete(p.routes, route)
				_ = e.session.Close()
			}
		})
		e.idle = timer
	}
}

// Close releases live streams and stops idle-session timers at service shutdown.
func (p *KCPSessionPool) Close() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		routes, retired := p.routes, p.retired
		p.routes, p.retired = nil, nil
		for _, e := range routes {
			if e.idle != nil {
				e.idle.Stop()
			}
		}
		p.mu.Unlock()
		// Closing smux waits for I/O workers. Let cancelled opens release
		// their references while the sockets shut down.
		for _, e := range routes {
			_ = e.session.Close()
		}
		for e := range retired {
			_ = e.session.Close()
		}
		p.opening.Wait()
	})
}

type kcpClientStream struct {
	*smux.Stream
	release func()
	once    sync.Once
	err     error
}

func (c *kcpClientStream) Close() error {
	c.once.Do(func() {
		c.err = c.Stream.Close()
		c.release()
	})
	return c.err
}

type kcpMuxListener struct {
	ln      *kcp.Listener
	cfg     KCPConfig
	streams chan net.Conn
	ctx     context.Context
	cancel  context.CancelCauseFunc
	once    sync.Once
	err     error
	done    chan struct{}
}

func newKCPMuxListener(raw *kcp.Listener, cfg KCPConfig) *kcpMuxListener {
	ctx, cancel := context.WithCancelCause(context.Background())
	l := &kcpMuxListener{
		ln: raw, cfg: cfg, streams: make(chan net.Conn),
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	go l.serve()
	return l
}

func (l *kcpMuxListener) Addr() net.Addr { return l.ln.Addr() }

func (l *kcpMuxListener) Accept() (net.Conn, error) {
	select {
	case <-l.ctx.Done():
		return nil, context.Cause(l.ctx)
	case stream := <-l.streams:
		if err := context.Cause(l.ctx); err != nil {
			_ = stream.Close()
			return nil, err
		}
		return stream, nil
	}
}

func (l *kcpMuxListener) stop(cause error) {
	l.once.Do(func() {
		l.cancel(cause)
		l.err = l.ln.Close()
	})
}

func (l *kcpMuxListener) Close() error {
	l.stop(net.ErrClosed)
	<-l.done
	return l.err
}

func (l *kcpMuxListener) serve() {
	var sessions sync.WaitGroup
	defer close(l.done)
	defer sessions.Wait()
	for {
		raw, err := l.ln.AcceptKCP()
		if err != nil {
			l.stop(err)
			return
		}
		if err := configureKCPSession(raw, l.cfg); err != nil {
			_ = raw.Close()
			l.stop(err)
			return
		}
		session, err := smux.Server(raw, kcpMuxConfig(l.cfg))
		if err != nil {
			_ = raw.Close()
			l.stop(err)
			return
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			l.acceptStreams(session)
		}()
	}
}

func (l *kcpMuxListener) acceptStreams(session *smux.Session) {
	closed := make(chan struct{})
	stop := context.AfterFunc(l.ctx, func() {
		_ = session.Close()
		close(closed)
	})
	defer func() {
		if stop() {
			_ = session.Close()
		} else {
			<-closed
		}
	}()
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		select {
		case l.streams <- stream:
		case <-session.CloseChan():
			return
		case <-l.ctx.Done():
			return
		}
	}
}
