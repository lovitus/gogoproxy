package utils

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// DialForProxyReply is called after the client has supplied its complete
// request. DNS and outbound handshakes have their own timeouts. An inbound
// HTTP/2 stream can close permanently if its idle handshake timer fires here.
func DialForProxyReply(client net.Conn, timeout time.Duration, dial func() (net.Conn, error)) (net.Conn, error) {
	if err := client.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	upstream, dialErr := dial()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if err := client.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		if upstream != nil {
			_ = upstream.Close()
		}
		return nil, errors.Join(dialErr, err)
	}
	return upstream, dialErr
}

// WriteFull writes the complete buffer or returns an error.
func WriteFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return fmt.Errorf("invalid write count %d", n)
		}
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
