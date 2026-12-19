package socks5

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestAcceptLoopReturnsPermanentListenerError(t *testing.T) {
	listener := newTerminalAcceptListener()
	service := &Service{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		service.acceptLoop(ctx, listener)
		close(done)
	}()

	select {
	case <-done:
		return
	case <-time.After(250 * time.Millisecond):
		cancel()
		listener.Close()
	}
	select {
	case <-done:
		t.Fatal("accept loop retried a permanent listener error instead of returning")
	case <-time.After(time.Second):
		t.Fatal("accept loop did not stop after cancellation")
	}
}

type terminalAcceptListener struct {
	closed chan struct{}
	once   sync.Once
}

func newTerminalAcceptListener() *terminalAcceptListener {
	return &terminalAcceptListener{closed: make(chan struct{})}
}

func (l *terminalAcceptListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
		return nil, errors.New("permanent listener failure")
	}
}

func (l *terminalAcceptListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *terminalAcceptListener) Addr() net.Addr { return &net.TCPAddr{} }
