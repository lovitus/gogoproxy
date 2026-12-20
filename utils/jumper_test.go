package utils

import (
	"context"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestDialJumperEndpointWithoutResolver(t *testing.T) {
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("nil resolver caused a panic: %v", recovered)
		}
	}()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			close(accepted)
			_ = conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := url.Parse("http://localhost:" + port)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := DialJumperEndpoint(context.Background(), endpoint, time.Second, "127.0.0.1", nil)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("jumper endpoint did not accept a connection")
	}
}
