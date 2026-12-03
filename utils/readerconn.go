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
	return c.Reader.Read(p)
}

func (c *ReaderConn) CloseWrite() error { return CloseWrite(c.Conn) }
