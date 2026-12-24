package utils

import (
	"errors"
	"io"
	"net"
	"sync"
)

func CloseWrite(conn io.Closer) error {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return errors.ErrUnsupported
}

type writerOnly struct {
	io.Writer
}

type readerOnly struct {
	io.Reader
}

type pooledReaderFrom struct {
	w io.Writer
}

func (p pooledReaderFrom) Write(b []byte) (int, error) {
	return p.w.Write(b)
}

func (p pooledReaderFrom) ReadFrom(r io.Reader) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(writerOnly{p.w}, r, *bufPtr)
}

// ReaderConn preserves bytes already buffered while a protocol handshake was
// parsed, while all writes and connection methods continue to use Conn.
type ReaderConn struct {
	net.Conn
	Reader io.Reader
	mu     sync.Mutex
}

func (c *ReaderConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Reader == nil {
		return c.Conn.Read(p)
	}
	return c.Reader.Read(p)
}

// ReadFrom delegates to the underlying Conn's io.ReaderFrom when available
// (preserving Linux splice(2) zero-copy on *net.TCPConn) and otherwise copies
// through a pooled 32 KiB buffer without recursing into ReadFrom.
func (c *ReaderConn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(writerOnly{c.Conn}, r, *bufPtr)
}

// WriteTo drains buffered handshake bytes through c.Reader and then lets
// io.WriterTo (including *bufio.Reader and io.MultiReader) hand off the
// underlying stream to w.ReadFrom (preserving Linux splice(2) zero-copy) or
// a pooled 32 KiB buffer copy when w does not implement io.ReaderFrom.
func (c *ReaderConn) WriteTo(w io.Writer) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Reader == nil {
		return copyPooled(w, c.Conn)
	}
	if wt, ok := c.Reader.(io.WriterTo); ok {
		if _, isRF := w.(io.ReaderFrom); isRF {
			return wt.WriteTo(w)
		}
		return wt.WriteTo(pooledReaderFrom{w: w})
	}
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(w, readerOnly{c.Reader}, *bufPtr)
}

func (c *ReaderConn) CloseWrite() error { return CloseWrite(c.Conn) }
