package sps

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSPSHTTPConnectDirectDoesNotSendNestedConnect(t *testing.T) {
	target := startTestEcho(t)
	svc := startTestSPS(t, Config{
		LocalAddrs: []string{"127.0.0.1:0"},
		LocalType:  "tcp",
		Timeout:    2 * time.Second,
	})
	conn := dialTestSPS(t, svc)
	defer conn.Close()

	writeConnect(t, conn, target)
	readConnectOK(t, conn)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", string(buf))
	}
}

func TestSPSHTTPConnectViaHTTPParentSendsSingleConnect(t *testing.T) {
	parentAddr, connectCount := startConnectEchoParent(t)
	svc := startTestSPS(t, Config{
		LocalAddrs:  []string{"127.0.0.1:0"},
		LocalType:   "tcp",
		ParentAddrs: []string{parentAddr},
		ParentType:  "tcp",
		ParentProto: "http",
		Timeout:     2 * time.Second,
	})
	conn := dialTestSPS(t, svc)
	defer conn.Close()

	writeConnect(t, conn, "example.com:443")
	readConnectOK(t, conn)
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("echo = %q", string(buf))
	}
	if got := atomic.LoadInt64(connectCount); got != 1 {
		t.Fatalf("parent CONNECT count = %d, want 1", got)
	}
}

func TestSPSLuminatiForcesHTTPParentForSOCKSClient(t *testing.T) {
	parentAddr, connectCount := startConnectEchoParent(t)
	svc := startTestSPS(t, Config{
		LocalAddrs:  []string{"127.0.0.1:0"},
		LocalType:   "tcp",
		ParentAddrs: []string{parentAddr},
		ParentType:  "tcp",
		ParentProto: "socks",
		Luminati:    true,
		Timeout:     2 * time.Second,
	})
	conn := dialTestSPS(t, svc)
	defer conn.Close()

	writeSocksConnect(t, conn, "example.com", 443)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", string(buf))
	}
	if got := atomic.LoadInt64(connectCount); got != 1 {
		t.Fatalf("parent CONNECT count = %d, want 1", got)
	}
}

func startTestSPS(t *testing.T, cfg Config) *Service {
	t.Helper()
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	if len(svc.lners) != 1 {
		t.Fatalf("listeners = %d", len(svc.lners))
	}
	return svc
}

func dialTestSPS(t *testing.T, svc *Service) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", svc.lners[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func writeConnect(t *testing.T, conn net.Conn, target string) {
	t.Helper()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
}

func readConnectOK(t *testing.T, conn net.Conn) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
}

func writeSocksConnect(t *testing.T, conn net.Conn, host string, port uint16) {
	t.Helper()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		t.Fatal(err)
	}
	if method[0] != 0x05 || method[1] != 0x00 {
		t.Fatalf("SOCKS method response = %#v", method)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	req = append(req, portBuf...)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("SOCKS reply = %#v", reply)
	}
}

func startConnectEchoParent(t *testing.T) (string, *int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var count int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "CONNECT ") {
					atomic.AddInt64(&count, 1)
				}
				for {
					h, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if h == "\r\n" {
						break
					}
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					n, err := br.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), &count
}
