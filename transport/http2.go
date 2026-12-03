package transport

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"goproxy/ss"
	"goproxy/utils"
)

// -----------------------------------------------------------------------
// Shared net.Conn wrapper for an HTTP/2 stream.
// -----------------------------------------------------------------------

type h2StreamConn struct {
	reader                  io.ReadCloser
	writer                  io.WriteCloser
	requestContext          context.Context // set on accepted streams
	closeTransport          func() error
	localAddr               net.Addr
	remoteAddr              net.Addr
	done                    chan struct{} // closed by Close(); may be nil for dialer side
	closeOnce               sync.Once
	deadlineMu              sync.Mutex
	readTimer               *time.Timer
	writeTimer              *time.Timer
	readDeadlineGeneration  uint64
	writeDeadlineGeneration uint64
	readTimedOut            bool
	writeTimedOut           bool
	closed                  bool
	closeErr                error
	readMu                  sync.Mutex
	writeMu                 sync.Mutex
}

func (c *h2StreamConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.reader.Read(b)
	if err != nil && c.deadlineExpired(true) {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (c *h2StreamConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.writer.Write(b)
	if err != nil && c.deadlineExpired(false) {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (c *h2StreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.deadlineMu.Lock()
		c.closed = true
		if c.readTimer != nil {
			c.readTimer.Stop()
		}
		if c.writeTimer != nil {
			c.writeTimer.Stop()
		}
		c.deadlineMu.Unlock()
		if c.closeTransport != nil {
			// Closing the dedicated socket also interrupts HTTP/2 frame writes.
			// Response.Body.Close may need the same frame writer to return credit.
			c.closeErr = c.closeTransport()
		}
		c.closeErr = errors.Join(c.closeErr, c.writer.Close(), c.reader.Close())
		if c.done != nil {
			close(c.done)
		}
	})
	return c.closeErr
}

func (c *h2StreamConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *h2StreamConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *h2StreamConn) SetDeadline(deadline time.Time) error {
	c.setDeadline(deadline, true)
	c.setDeadline(deadline, false)
	return nil
}
func (c *h2StreamConn) SetReadDeadline(deadline time.Time) error {
	c.setDeadline(deadline, true)
	return nil
}
func (c *h2StreamConn) SetWriteDeadline(deadline time.Time) error {
	c.setDeadline(deadline, false)
	return nil
}

func (c *h2StreamConn) setDeadline(deadline time.Time, read bool) {
	c.deadlineMu.Lock()
	timer := &c.writeTimer
	timedOut := &c.writeTimedOut
	generation := &c.writeDeadlineGeneration
	if read {
		timer = &c.readTimer
		timedOut = &c.readTimedOut
		generation = &c.readDeadlineGeneration
	}
	*generation = *generation + 1
	currentGeneration := *generation
	if *timer != nil {
		(*timer).Stop()
		*timer = nil
	}
	*timedOut = false
	if c.closed {
		c.deadlineMu.Unlock()
		return
	}
	if deadline.IsZero() {
		c.deadlineMu.Unlock()
		return
	}
	delay := time.Until(deadline)
	if delay <= 0 {
		*timedOut = true
		c.deadlineMu.Unlock()
		_ = c.Close()
		return
	}
	*timer = time.AfterFunc(delay, func() {
		c.deadlineMu.Lock()
		if *generation != currentGeneration {
			c.deadlineMu.Unlock()
			return
		}
		*timedOut = true
		c.deadlineMu.Unlock()
		_ = c.Close()
	})
	c.deadlineMu.Unlock()
}

func (c *h2StreamConn) deadlineExpired(read bool) bool {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if read {
		return c.readTimedOut
	}
	return c.writeTimedOut
}

// flushWriter wraps http.ResponseWriter as an io.WriteCloser that flushes after each write.
type flushWriter struct {
	w      http.ResponseWriter
	mu     sync.Mutex
	closed bool
	sent   bool
}

func (fw *flushWriter) status(code int) error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed || fw.sent {
		return net.ErrClosed
	}
	if code == http.StatusProxyAuthRequired {
		fw.w.Header().Set("Proxy-Authenticate", utils.ProxyAuthChallenge)
	}
	fw.sent = true
	fw.w.WriteHeader(code)
	return http.NewResponseController(fw.w).Flush()
}

func (fw *flushWriter) Write(b []byte) (int, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed || !fw.sent {
		return 0, net.ErrClosed
	}
	n, err := fw.w.Write(b)
	if n > 0 && err == nil {
		err = http.NewResponseController(fw.w).Flush()
	}
	return n, err
}

func (fw *flushWriter) Close() error {
	// The handler owns ResponseWriter until it returns. Interrupt a write
	// blocked by HTTP/2 flow control and join it before releasing the handler.
	if !fw.mu.TryLock() {
		_ = http.NewResponseController(fw.w).SetWriteDeadline(time.Now())
		fw.mu.Lock()
	}
	fw.closed = true
	if !fw.sent {
		// Rejection at the connection limit or cancellation before authorization.
		// net/http would otherwise send an implicit 200 on handler return.
		fw.w.WriteHeader(http.StatusServiceUnavailable)
	}
	fw.mu.Unlock()
	return nil
}

// dummyAddr implements net.Addr with a plain string.
type dummyAddr struct {
	network string
	addr    string
}

func (a *dummyAddr) Network() string { return a.network }
func (a *dummyAddr) String() string  { return a.addr }

// -----------------------------------------------------------------------
// H2C (cleartext HTTP/2) Listener
// -----------------------------------------------------------------------

type h2cAccepter struct {
	inner     net.Listener
	connCh    chan net.Conn
	doneCh    <-chan struct{}
	cancel    context.CancelFunc
	served    chan struct{}
	srv       *http.Server
	closeOnce sync.Once
	closeErr  error
}

// A regular HTTP/2 CONNECT has :authority and no :path. Serve it directly
// so a path-based ServeMux cannot redirect it before the stream is accepted.
// HTTP2ProxyConn carries the decoded CONNECT request until the service has
// checked credentials, access rules and the destination connection.
type HTTP2ProxyConn struct {
	*h2StreamConn
	Request  *http.Request
	response *flushWriter
}

func (c *HTTP2ProxyConn) WriteProxyStatus(code int) error { return c.response.status(code) }

// InboundContext returns the lifetime of an accepted HTTP/2 stream, including
// a byte-stream carrier inside the optional compression and encryption wrappers.
// Other listeners use the service context.
func InboundContext(service context.Context, conn net.Conn) context.Context {
	for {
		switch c := conn.(type) {
		case *HTTP2ProxyConn:
			return c.Request.Context()
		case *h2StreamConn:
			return c.requestContext
		case *compressConn:
			conn = c.Conn
		case *ss.Conn:
			conn = c.Conn
		default:
			return service
		}
	}
}

func (l *h2cAccepter) connectHandler(network string, proxy bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "HTTP/2 required", http.StatusHTTPVersionNotSupported)
			return
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		response := &flushWriter{w: w}
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if local == nil {
			local = l.inner.Addr()
		}
		conn := &h2StreamConn{
			reader:         r.Body,
			writer:         response,
			requestContext: r.Context(),
			remoteAddr:     &dummyAddr{network, r.RemoteAddr},
			localAddr:      local,
			done:           make(chan struct{}),
		}
		defer conn.Close()
		var accepted net.Conn = conn
		if proxy && r.Header.Get("Goproxy-Transport") != "stream" {
			accepted = &HTTP2ProxyConn{h2StreamConn: conn, Request: r.Clone(r.Context()), response: response}
		} else if err := response.status(http.StatusOK); err != nil {
			return
		}
		select {
		case l.connCh <- accepted:
		case <-l.doneCh:
			return
		case <-r.Context().Done():
			return
		}
		select {
		case <-conn.done:
		case <-l.doneCh:
		case <-r.Context().Done():
		}
	}
}

func (l *h2cAccepter) Accept() (net.Conn, error) {
	select {
	case <-l.doneCh:
		return nil, net.ErrClosed
	default:
	}
	select {
	case conn := <-l.connCh:
		select {
		case <-l.doneCh:
			_ = conn.Close()
			return nil, net.ErrClosed
		default:
		}
		return conn, nil
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *h2cAccepter) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		l.closeErr = l.srv.Close()
		<-l.served
	})
	return l.closeErr
}

func (l *h2cAccepter) Addr() net.Addr { return l.inner.Addr() }

// -----------------------------------------------------------------------
// H2 (TLS HTTP/2) Listener
// -----------------------------------------------------------------------

type h2ListenerFactory struct {
	opts Options
}

func (f *h2ListenerFactory) Listen(ctx context.Context, addr string) (net.Listener, error) {
	var tlsCfg *tls.Config
	if f.opts.Type == "h2" {
		var err error
		tlsCfg, err = proxyServerTLSConfig(f.opts)
		if err != nil {
			return nil, fmt.Errorf("h2 listener TLS: %w", err)
		}
		tlsCfg.NextProtos = []string{"h2"}
	}
	inner, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tlsCfg != nil {
		inner = tls.NewListener(inner, tlsCfg)
	}
	ctx, cancel := context.WithCancel(ctx)
	al := &h2cAccepter{inner: inner, connCh: make(chan net.Conn), doneCh: ctx.Done(), cancel: cancel, served: make(chan struct{})}
	handler := al.connectHandler(f.opts.Type, f.opts.UsesHTTP2Proxy())
	protocols := new(http.Protocols)
	srv := &http.Server{
		Handler: handler, Protocols: protocols, BaseContext: func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	settings := hardenedH2Server()
	if tlsCfg != nil {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetUnencryptedHTTP2(true)
		protocols.SetHTTP1(true)
		// net/http owns prior-knowledge connections. Retain the older Upgrade
		// handshake and explicitly close its hijacked socket on listener shutdown.
		type socketKey struct{}
		srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, socketKey{}, c)
		}
		upgrade := http.MaxBytesHandler(h2c.NewHandler(handler, settings), 64<<10)
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor == 1 && strings.EqualFold(r.Header.Get("Upgrade"), "h2c") {
				socket := r.Context().Value(socketKey{}).(net.Conn)
				stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
				defer stop()
				upgrade.ServeHTTP(w, r)
				return
			}
			handler(w, r)
		})
	}
	if err := http2.ConfigureServer(srv, settings); err != nil {
		cancel()
		inner.Close()
		return nil, fmt.Errorf("h2 configure server: %w", err)
	}
	al.srv = srv
	context.AfterFunc(ctx, func() { _ = al.Close() })
	go func() {
		_ = srv.Serve(inner)
		close(al.served)
		cancel()
	}()
	return al, nil
}

// -----------------------------------------------------------------------
// H2C Connect — upgrades a raw TCP conn to H2C and opens a CONNECT stream.
// rawConn must be a fresh connection to the H2C proxy server.
// -----------------------------------------------------------------------

// H2CConnect upgrades rawConn to HTTP/2 cleartext and sends a CONNECT request
// for target. Returns a net.Conn backed by the H2 stream on success.
func H2CConnect(rawConn net.Conn, target, user, pass string) (net.Conn, error) {
	return h2connect(rawConn, target, user, pass, false, false)
}

// H2Connect upgrades rawConn (assumed to be a TLS conn) to HTTP/2 and sends
// a CONNECT request for target.
func H2Connect(rawConn net.Conn, target, user, pass string) (net.Conn, error) {
	return h2connect(rawConn, target, user, pass, true, false)
}

type h2StreamDialer struct {
	inner   Dialer
	tls     bool
	timeout time.Duration
}

func (d *h2StreamDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	raw, err := d.inner.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	stream, err := h2connect(raw, addr, "", "", d.tls, true)
	if !stop() || ctx.Err() != nil {
		if stream != nil {
			_ = stream.Close()
		}
		err = ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return stream, nil
}

func h2connect(rawConn net.Conn, target, user, pass string, isTLS, carrier bool) (net.Conn, error) {
	if rawConn == nil {
		return nil, fmt.Errorf("h2 CONNECT requires a connection")
	}
	pr, pw := io.Pipe()
	scheme, network := "http", "h2c"
	if isTLS {
		scheme, network = "https", "h2"
	}
	req, err := http.NewRequest(http.MethodConnect, scheme+"://"+target+"/", pr)
	if err != nil {
		pr.Close()
		pw.Close()
		return nil, err
	}
	req.Host = target
	if carrier {
		// The enclosed service will handle its own protocol and credentials.
		req.Header.Set("Goproxy-Transport", "stream")
	}
	if user != "" || pass != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+creds)
	}

	cc, err := (&http2.Transport{AllowHTTP: !isTLS}).NewClientConn(rawConn)
	if err != nil {
		pr.Close()
		pw.Close()
		return nil, err
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		cc.Close()
		pr.Close()
		pw.Close()
		return nil, fmt.Errorf("%s CONNECT %s: %w", network, target, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		cc.Close()
		resp.Body.Close()
		pr.Close()
		pw.Close()
		return nil, fmt.Errorf("%s CONNECT %s: status %d", network, target, resp.StatusCode)
	}
	return &h2ClientStream{&h2StreamConn{
		reader: resp.Body, writer: pw, closeTransport: cc.Close,
		localAddr: rawConn.LocalAddr(), remoteAddr: &dummyAddr{network, target},
	}}, nil
}

func hardenedH2Server() *http2.Server {
	return &http2.Server{
		MaxConcurrentStreams: 256,
		ReadIdleTimeout:      30 * time.Second,
		PingTimeout:          10 * time.Second,
		WriteByteTimeout:     30 * time.Second,
	}
}

type h2ClientStream struct{ *h2StreamConn }

func (c *h2ClientStream) CloseWrite() error { return c.writer.Close() }
