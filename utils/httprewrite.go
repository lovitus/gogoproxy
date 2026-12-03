package utils

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RewriteHTTPHostConn rewrites HTTP/1 requests from conn. The relay must also
// write responses through the returned connection so it can observe upgrades.
// Detection starts in Read so a preconnected client can stay idle and a
// server-first protocol can send its greeting through Write.
func RewriteHTTPHostConn(conn net.Conn, host string) net.Conn {
	if conn == nil || host == "" || len(host) > 4096 {
		return conn
	}
	authority, err := url.Parse("http://" + host)
	if err != nil || authority.Host != host || authority.Hostname() == "" || authority.User != nil {
		return conn
	}
	wire := &httpHostWire{src: conn}
	c := &httpHostConn{Conn: conn, wire: wire, in: bufio.NewReaderSize(wire, httpHostHeadLimit), host: host}
	c.ctx, c.cancel = context.WithCancelCause(context.Background())
	if remote := conn.RemoteAddr(); remote != nil {
		if addr, err := netip.ParseAddrPort(remote.String()); err == nil {
			c.peerIP = addr.Addr().WithZone("").Unmap().String()
		}
	}
	c.requests = make(chan *httpHostExchange, 64)
	c.responseIn, c.responseOut = io.Pipe()
	return c
}

const (
	httpHostUndecided uint32 = iota
	httpHostHTTP1
	httpHostRaw
)

type httpHostExchange struct {
	method   string
	close    bool
	offers   map[string]struct{}
	decision chan struct{}
	uploaded atomic.Bool
}

type httpHostConn struct {
	net.Conn
	host, peerIP string
	ctx          context.Context
	cancel       context.CancelCauseFunc
	mode         atomic.Uint32
	closeOnce    sync.Once
	closeErr     error

	readMu   sync.Mutex
	in       *bufio.Reader
	wire     *httpHostWire
	prefix   []byte
	request  *http.Request
	current  *httpHostExchange
	chunkEOF bool
	scratch  [1024]byte

	requests    chan *httpHostExchange
	writeMu     sync.Mutex
	responseIn  *io.PipeReader
	responseOut *io.PipeWriter
	watching    bool

	deadlineMu sync.Mutex
	readUntil  time.Time
	probeUntil time.Time
	probing    bool
	changed    chan struct{}
}

// Only the reader consumes buffered bytes. The first upstream Write can win
// while Peek is blocked; the lock makes that choice atomic with beginRequest.
func (c *httpHostConn) readFirstRequest() error {
	c.deadlineMu.Lock()
	if c.mode.Load() != httpHostUndecided {
		c.deadlineMu.Unlock()
		return nil
	}
	c.probing = true
	c.deadlineMu.Unlock()

	head, err := peekHTTPHostHead(c.in, c.probeDeadline)

	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.probing = false
	expired := errors.Is(err, os.ErrDeadlineExceeded) && !c.probeUntil.IsZero() &&
		(c.readUntil.IsZero() || c.probeUntil.Before(c.readUntil)) && !time.Now().Before(c.probeUntil)
	if !c.probeUntil.IsZero() {
		c.probeUntil = time.Time{}
		if resetErr := c.Conn.SetReadDeadline(c.readUntil); resetErr != nil &&
			!errors.Is(resetErr, io.ErrClosedPipe) && !errors.Is(resetErr, net.ErrClosed) {
			return resetErr
		}
	}
	if c.mode.Load() == httpHostRaw {
		return nil
	}
	switch {
	case expired, errors.Is(err, errOtherProtocol), errors.Is(err, io.ErrUnexpectedEOF), err == io.EOF:
		c.mode.Store(httpHostRaw)
		return nil
	case err != nil:
		return err
	}
	if err := c.beginRequest(head); err != nil {
		return err
	}
	c.mode.Store(httpHostHTTP1)
	return nil
}

func (c *httpHostConn) probeDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.mode.Load() == httpHostRaw {
		return errOtherProtocol
	}
	if c.probeUntil.Equal(t) {
		return nil
	}
	if err := c.Conn.SetReadDeadline(earlierHTTPHostDeadline(c.readUntil, t)); err != nil {
		// A peer can close immediately after sending an ambiguous prefix.
		// Leave the prefix in the reader for delivery before EOF.
		if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, errors.ErrUnsupported) {
			return errOtherProtocol
		}
		return err
	}
	c.probeUntil = t
	return nil
}

func earlierHTTPHostDeadline(caller, probe time.Time) time.Time {
	if !probe.IsZero() && (caller.IsZero() || probe.Before(caller)) {
		return probe
	}
	return caller
}

func (c *httpHostConn) serverFirst() error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.mode.Load() == httpHostUndecided {
		c.mode.Store(httpHostRaw)
		if c.probing {
			// Wake Peek even when it already holds client bytes. The reader
			// restores the caller's deadline before replaying them.
			c.probeUntil = time.Now()
			return c.Conn.SetReadDeadline(earlierHTTPHostDeadline(c.readUntil, c.probeUntil))
		}
	}
	return nil
}

func (c *httpHostConn) beginRequest(head []byte) error {
	// ReadRequest consumes this reader and can canonicalize field names in
	// place. Preserve the original spelling of fields we pass through.
	if err := validateHTTPHostHead(head); err != nil {
		return err
	}
	head = bytes.Clone(head)
	req, err := http.ReadRequest(c.in)
	if err != nil {
		return err
	}
	if req.ProtoMajor != 1 || req.ProtoMinor > 1 {
		return errors.New("unsupported HTTP request version")
	}
	if err := validHTTPHostTrailers(req.Trailer); err != nil {
		return err
	}
	for _, value := range req.Header.Values("Connection") {
		for field := range strings.SplitSeq(value, ",") {
			if httpHostIdentityField(strings.TrimSpace(field)) {
				return errors.New("Connection nominates a rewritten HTTP field")
			}
		}
	}
	c.prefix = rewrittenHTTPHostHead(head, req, c.host, c.peerIP)
	if len(c.prefix) > httpHostHeadLimit {
		return errHTTPHeadLimit
	}
	x := &httpHostExchange{method: req.Method, close: req.Close}
	if headerHasHTTPToken(req.Header, "Connection", "upgrade") {
		x.offers = httpProtocolList(req.Header)
		if len(x.offers) == 0 {
			return errors.New("missing or invalid HTTP Upgrade offer")
		}
	}
	if req.Method == http.MethodConnect || len(x.offers) != 0 {
		x.decision = make(chan struct{})
	}
	c.request, c.current = req, x
	switch {
	case req.Body == http.NoBody:
		c.finishUpload()
	case len(req.TransferEncoding) != 0:
		buffered, _ := c.in.Peek(c.in.Buffered())
		c.wire.beginChunked(buffered)
	case c.in.Buffered() > 0 && req.ContentLength > 0:
		// Preserve the original first-read contract without waiting for a
		// single body byte that hasn't already arrived (notably for Expect).
		n := int(min(int64(c.in.Buffered()), req.ContentLength))
		end := len(c.prefix)
		c.prefix = append(c.prefix, make([]byte, n)...)
		if _, err := io.ReadFull(req.Body, c.prefix[end:]); err != nil {
			return err
		}
		if int64(n) == req.ContentLength {
			c.finishUpload()
		}
	}
	select {
	case c.requests <- x:
		return nil
	default:
		return errors.New("HTTP pipeline exceeds pending request limit")
	}
}

func (c *httpHostConn) finishUpload() {
	_ = c.request.Body.Close() // called only at the known end of this body
	c.current.uploaded.Store(true)
	c.request = nil
	c.wire.record = nil
	c.chunkEOF = false
}

func (c *httpHostConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(p) != 0 {
		if err := context.Cause(c.ctx); err != nil {
			return 0, err
		}
		if len(c.prefix) != 0 {
			n := copy(p, c.prefix)
			c.prefix = c.prefix[n:]
			return n, nil
		}
		if c.request != nil {
			n, err := c.readBody(p)
			if err != nil {
				c.stop(err)
				return n, err
			}
			if n != 0 {
				return n, nil
			}
			continue
		}
		if c.current != nil && c.current.decision != nil {
			if err := c.waitDecision(c.current.decision); err != nil {
				return 0, err
			}
		}
		c.current = nil
		switch c.mode.Load() {
		case httpHostRaw:
			return c.in.Read(p)
		case httpHostUndecided:
			if err := c.readFirstRequest(); err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					c.stop(err)
				}
				return 0, err
			}
			continue
		}
		head, err := peekHTTPHostHead(c.in, nil)
		if err != nil {
			if errors.Is(err, errHTTPHeadLimit) || errors.Is(err, io.ErrUnexpectedEOF) {
				c.stop(err)
			}
			return 0, err
		}
		if err := c.beginRequest(head); err != nil {
			c.stop(err)
			return 0, err
		}
	}
	return 0, nil
}

func (c *httpHostConn) readBody(p []byte) (int, error) {
	if c.wire.record == nil {
		n, err := c.request.Body.Read(p)
		if err == io.EOF {
			c.finishUpload()
			err = nil
		}
		return n, err
	}
	for {
		// net/http owns chunk decoding. Only expose bytes it actually
		// consumed. Its buffered suffix may already contain the next GET.
		ready := c.wire.record.Len() - c.in.Buffered()
		if ready > 0 {
			n := copy(p, c.wire.record.Next(min(ready, len(p))))
			if n == ready && c.chunkEOF {
				c.finishUpload()
			}
			return n, nil
		}
		if c.chunkEOF {
			c.finishUpload()
			return 0, nil
		}
		_, err := c.request.Body.Read(c.scratch[:])
		if err == io.EOF {
			if err := validHTTPHostTrailers(c.request.Trailer); err != nil {
				return 0, err
			}
			c.chunkEOF = true
		} else if err != nil {
			return 0, err
		}
	}
}

// Write preserves the original response bytes. The observer gets the bytes
// first so a successful switch also releases any optimistic client payload
// when the server's first tunnel frame shares this Write with its handshake.
func (c *httpHostConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := context.Cause(c.ctx); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.mode.Load() == httpHostUndecided {
		if err := c.serverFirst(); err != nil {
			c.stop(err)
			return 0, err
		}
	}
	if c.mode.Load() == httpHostHTTP1 {
		if !c.watching {
			c.watching = true
			go c.observeResponses()
		}
		if _, err := c.responseOut.Write(p); err != nil && !errors.Is(err, io.EOF) && c.mode.Load() != httpHostRaw {
			c.stop(err)
			return 0, err
		}
	}
	written := 0
	for written < len(p) {
		n, err := c.Conn.Write(p[written:])
		if n < 0 || n > len(p)-written || (n == 0 && err == nil) {
			err, n = io.ErrShortWrite, 0
		}
		written += n
		if err != nil {
			c.stop(err)
			return written, err
		}
	}
	return written, nil
}

func (c *httpHostConn) observeResponses() {
	err := c.readResponses(bufio.NewReaderSize(c.responseIn, httpHostHeadLimit))
	// Release a writer even if it supplied extra bytes in the final Write.
	_ = c.responseIn.CloseWithError(err)
	if c.mode.Load() == httpHostRaw || c.ctx.Err() != nil {
		return
	}
	if err != io.EOF {
		c.stop(err)
		return
	}
	// The final response (including its body) must reach the client before
	// an early rejection interrupts a still-blocked request-body Read.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.stop(err)
}

func (c *httpHostConn) readResponses(r *bufio.Reader) error {
	var x *httpHostExchange
	for {
		head, err := peekHTTPHostHead(r, nil)
		if err != nil {
			return err
		}
		if x == nil {
			select {
			case x = <-c.requests:
			default:
				return errors.New("HTTP response without a pending request")
			}
		}
		resp, err := readHTTPHostResponse(r, head, x.method)
		if err != nil {
			return err
		}
		if resp.ProtoMajor != 1 || resp.ProtoMinor > 1 || resp.StatusCode < 100 {
			return errors.New("invalid HTTP response")
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if !matchedHTTPUpgrade(x.offers, resp.Header) {
				return errors.New("unexpected HTTP protocol switch")
			}
		} else if resp.StatusCode < 200 {
			continue
		}
		if resp.StatusCode == http.StatusSwitchingProtocols || (x.method == http.MethodConnect && resp.StatusCode/100 == 2) {
			c.mode.Store(httpHostRaw)
			close(x.decision)
			return io.EOF
		}
		// An early 2xx on a persistent connection can acknowledge a POST
		// while the origin continues reading its body (RFC 9110, 10.1.1).
		rejectedUpload := resp.StatusCode >= 300 && !x.uploaded.Load()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return err
		}
		if err := resp.Body.Close(); err != nil {
			return err
		}
		if rejectedUpload || x.close || resp.Close {
			return io.EOF
		}
		if x.decision != nil {
			close(x.decision)
		}
		x = nil
	}
}

func (c *httpHostConn) stop(reason error) error {
	c.closeOnce.Do(func() {
		c.cancel(reason)
		_ = c.responseOut.CloseWithError(reason)
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *httpHostConn) Close() error { return c.stop(net.ErrClosed) }

func (c *httpHostConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.mode.Load() == httpHostUndecided {
		if err := c.serverFirst(); err != nil {
			return err
		}
	}
	if c.mode.Load() == httpHostHTTP1 {
		// Supply upstream EOF to close-delimited responses and to any
		// reader waiting for a switch that the upstream never answered.
		if !c.watching {
			return c.Close()
		}
		_ = c.responseOut.Close()
	}
	return CloseWrite(c.Conn)
}

func (c *httpHostConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if err := c.Conn.SetReadDeadline(earlierHTTPHostDeadline(t, c.probeUntil)); err != nil {
		return err
	}
	c.readUntil = t
	if c.changed != nil {
		close(c.changed)
		c.changed = nil
	}
	return nil
}

func (c *httpHostConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *httpHostConn) waitDecision(decision <-chan struct{}) error {
	for {
		c.deadlineMu.Lock()
		if c.changed == nil {
			c.changed = make(chan struct{})
		}
		changed, until := c.changed, c.readUntil
		c.deadlineMu.Unlock()
		var timer *time.Timer
		var timeout <-chan time.Time
		if !until.IsZero() {
			timer = time.NewTimer(time.Until(until))
			timeout = timer.C
		}
		select {
		case <-decision:
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-c.ctx.Done():
		case <-timeout:
			return os.ErrDeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
		return context.Cause(c.ctx)
	}
}
