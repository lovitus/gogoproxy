package http

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"testing"
	"time"

	"goproxy/utils"
)

func TestTransparentTLSUsesSNIAndPreservesClientHello(t *testing.T) {
	hello := captureTLSClientHello(t, "transparent.example")
	parent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	targetCh := make(chan string, 1)
	parentErr := make(chan error, 1)
	go func() {
		conn, err := parent.Accept()
		if err != nil {
			parentErr <- err
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := nethttp.ReadRequest(br)
		if err != nil {
			parentErr <- err
			return
		}
		targetCh <- req.Host
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			parentErr <- err
			return
		}
		_, err = io.Copy(conn, br)
		parentErr <- err
	}()

	svc, err := New(Config{
		LocalAddrs:  []string{"127.0.0.1:0"},
		LocalType:   "tcp",
		ParentAddrs: []string{parent.Addr().String()},
		ParentType:  "tcp",
		Always:      true,
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	client, err := net.Dial("tcp", svc.listeners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len(hello))
	if _, err := io.ReadFull(client, echoed); err != nil {
		t.Fatal(err)
	}
	if string(echoed) != string(hello) {
		t.Fatal("transparent TLS relay changed ClientHello bytes")
	}
	if got := <-targetCh; got != "transparent.example:443" {
		t.Fatalf("CONNECT target = %q", got)
	}
	_ = client.Close()
	if err := <-parentErr; err != nil {
		t.Fatal(err)
	}
}

func captureTLSClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake() //nolint:gosec
	}()
	buf := make([]byte, utils.MaxPeekClientHello)
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(fmt.Errorf("capture ClientHello: %w", err))
	}
	_ = server.Close()
	_ = client.Close()
	<-errCh
	return append([]byte(nil), buf[:n]...)
}

func TestTransparentHTTP10WithoutHostFallsBackToOriginalDst(t *testing.T) {
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	originDone := make(chan error, 1)
	go func() {
		conn, err := origin.Accept()
		if err != nil {
			originDone <- err
			return
		}
		defer conn.Close()
		req, err := nethttp.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			originDone <- err
			return
		}
		if req.URL.Path != "/http10" {
			originDone <- fmt.Errorf("unexpected path %q", req.URL.Path)
			return
		}
		_, err = io.WriteString(conn, "HTTP/1.0 200 OK\r\nContent-Length: 4\r\n\r\npong")
		originDone <- err
	}()

	svc, err := New(Config{
		LocalAddrs: []string{"127.0.0.1:0"},
		LocalType:  "tcp",
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.originalDst = func(net.Conn) (string, error) {
		return origin.Addr().String(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	client, err := net.Dial("tcp", svc.listeners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(client, "GET /http10 HTTP/1.0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := nethttp.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != nethttp.StatusOK || string(body) != "pong" {
		t.Fatalf("HTTP/1.0 transparent response = %d %q, err=%v", resp.StatusCode, body, err)
	}
	if err := <-originDone; err != nil {
		t.Fatal(err)
	}
}
