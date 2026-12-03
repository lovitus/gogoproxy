package transport

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sync"

	"goproxy/utils"

	"github.com/golang/snappy"
)

type compressDialer struct {
	inner Dialer
}

func (d *compressDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := d.inner.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	return newCompressConn(conn), nil
}

type compressListener struct {
	inner Listener
}

func (l *compressListener) Listen(ctx context.Context, addr string) (net.Listener, error) {
	ln, err := l.inner.Listen(ctx, addr)
	if err != nil {
		return nil, err
	}
	return &compressNetListener{Listener: ln}, nil
}

type compressNetListener struct {
	net.Listener
}

func (l *compressNetListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newCompressConn(conn), nil
}

type compressConn struct {
	net.Conn
	rmu    sync.Mutex
	prefix *bufio.Reader
	r      *snappy.Reader
	wmu    sync.Mutex
	w      *snappy.Writer
}

func newCompressConn(conn net.Conn) *compressConn {
	return &compressConn{Conn: conn}
}

func (c *compressConn) CloseWrite() error { return utils.CloseWrite(c.Conn) }

// SnappyStream wraps the application portion of an established mux stream.
func SnappyStream(conn net.Conn) net.Conn { return newCompressConn(conn) }

func (c *compressConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.r == nil {
		// An initial protocol probe can expire and then clear its deadline.
		// Snappy retains read errors, so keep a partial identifier here until
		// the decoder can consume it without a network read.
		if c.prefix == nil {
			c.prefix = bufio.NewReaderSize(c.Conn, 16)
		}
		h, err := c.prefix.Peek(4)
		if err != nil {
			if err == io.EOF && len(h) != 0 {
				return 0, snappy.ErrCorrupt
			}
			return 0, err
		}
		if string(h) != "\xff\x06\x00\x00" {
			return 0, snappy.ErrCorrupt
		}
		if _, err := c.prefix.Peek(10); err != nil {
			if err == io.EOF {
				return 0, snappy.ErrCorrupt
			}
			return 0, err
		}
		c.r = snappy.NewReader(c.prefix)
		c.prefix = nil
	}
	return c.r.Read(p)
}

func (c *compressConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.w == nil {
		c.w = snappy.NewBufferedWriter(snappySink{c.Conn})
	}

	// A Snappy data chunk holds at most 64 KiB of plaintext. Count only
	// whole chunks that reached the wire, including when the final flush fails.
	const maxChunk = 64 << 10
	written := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), maxChunk)]
		if _, err := c.w.Write(chunk); err != nil {
			return written, err
		}
		if err := c.w.Flush(); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// The Snappy encoder checks its sink's error, but ignores its byte count.
type snappySink struct{ w io.Writer }

func (s snappySink) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := s.w.Write(p[written:])
		if n < 0 || n > len(p)-written {
			return written, fmt.Errorf("invalid compressed write count %d", n)
		}
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}
