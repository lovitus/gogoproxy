package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"goproxy/ss"
)

func TestHTTPJumperDial(t *testing.T) {
	target := startEchoServer(t)
	proxy := startConnectProxy(t)

	dialer, err := NewDialer(Options{
		Type:    "tcp",
		Jumper:  "http://" + proxy,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", string(buf))
	}
}

func TestSOCKS5JumperDial(t *testing.T) {
	target := startEchoServer(t)
	proxy := startSocks5Proxy(t)

	dialer, err := NewDialer(Options{
		Type:    "tcp",
		Jumper:  "socks5://" + proxy,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("echo = %q, want pong", string(buf))
	}
}

func TestSSJumperDial(t *testing.T) {
	testSSJumperDial(t, "aes-256-cfb")
}

func testSSJumperDial(t *testing.T, method string) {
	target := startEchoServer(t)
	proxy := startSSProxy(t, method, "secret")

	dialer, err := NewDialer(Options{
		Type:    "tcp",
		Jumper:  "ss://" + method + ":secret@" + proxy,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "data" {
		t.Fatalf("echo = %q, want data", string(buf))
	}
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c) //nolint:errcheck
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startConnectProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConnectProxyConn(conn)
		}
	}()
	return ln.Addr().String()
}

func handleConnectProxyConn(client net.Conn) {
	defer client.Close()
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		fmt.Fprint(client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return
	}
	target, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
	if err != nil {
		fmt.Fprint(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer target.Close()
	fmt.Fprint(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(target, br) //nolint:errcheck
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, target) //nolint:errcheck
		done <- struct{}{}
	}()
	<-done
}

func startSocks5Proxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocks5ProxyConn(conn)
		}
	}()
	return ln.Addr().String()
}

func handleSocks5ProxyConn(client net.Conn) {
	defer client.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(client, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(client, reqHdr); err != nil {
		return
	}
	if reqHdr[1] != 0x01 {
		return
	}
	host, err := readTestSocksAddr(client, reqHdr[3])
	if err != nil {
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(client, portBuf); err != nil {
		return
	}
	target, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, binary.BigEndian.Uint16(portBuf)), 2*time.Second)
	if err != nil {
		client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		return
	}
	defer target.Close()
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(target, client) //nolint:errcheck
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, target) //nolint:errcheck
		done <- struct{}{}
	}()
	<-done
}

func readTestSocksAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("unsupported atyp %d", atyp)
	}
}

func startSSProxy(t *testing.T, method, key string) string {
	t.Helper()
	spec, err := ss.NewCipherSpec(method, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSSProxyConn(conn, spec)
		}
	}()
	return ln.Addr().String()
}

func handleSSProxyConn(raw net.Conn, spec ss.CipherSpec) {
	defer raw.Close()
	conn, err := ss.WrapServerConn(raw, spec)
	if err != nil {
		return
	}
	targetAddr, err := ss.ReadAddr(conn)
	if err != nil {
		return
	}
	target, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
	if err != nil {
		return
	}
	defer target.Close()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(target, conn) //nolint:errcheck
		done <- struct{}{}
	}()
	go func() {
		io.Copy(conn, target) //nolint:errcheck
		done <- struct{}{}
	}()
	<-done
}
