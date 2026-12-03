package sps

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/shadowsocks/go-shadowsocks2/socks"

	standalone "goproxy/services/socks5"
)

func TestCascadeConnectBoundAddress(t *testing.T) {
	target := startTestEcho(t)
	domain := "127.0.0.90"
	for _, service := range []string{"socks5", "sps"} {
		for _, tc := range []struct {
			name string
			addr []byte
		}{
			{"IPv4", []byte{1, 192, 0, 2, 7, 0x09, 0x83}},
			{"IPv6", append(append([]byte{4}, net.ParseIP("2001:db8::7").To16()...), 0xab, 0xcd)},
			{"mapped IPv6", append(append([]byte{4}, net.ParseIP("::ffff:192.0.2.7").To16()...), 0, 0)},
			{"numeric domain", append(append([]byte{3, byte(len(domain))}, domain...), 0x17, 0x71)},
		} {
			t.Run(service+"/"+tc.name, func(t *testing.T) {
				parent, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = parent.Close() })
				done := make(chan error, 1)
				go func() { done <- serveBoundReply(parent, target, tc.addr) }()
				ep := []string{"socks5://" + parent.Addr().String()}
				var address string
				if service == "sps" {
					_, address = startSPSTestService(t, Config{ParentAddrs: ep, LBRetryTime: time.Hour})
				} else {
					address = freeTCPAddr(t)
					svc, err := standalone.New(standalone.Config{
						LocalAddrs: []string{address}, LocalType: "tcp", ParentAddrs: ep,
						Always: true, Timeout: 3 * time.Second, LBRetryTime: time.Hour,
					})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(svc.Stop)
					if err := svc.Start(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
				conn := cascadeDial(t, address)
				cascadeGreet(t, conn, "")
				got := cascadeCommand(t, conn, 1, target)
				if !bytes.Equal(got, tc.addr) {
					t.Fatalf("BND address bytes = %x, want %x", []byte(got), tc.addr)
				}
				if got := string(spsReadExactly(t, conn, 5)); got != "ready" {
					t.Fatalf("first tunnel bytes = %q", got)
				}
				if _, err := io.WriteString(conn, "ping"); err != nil {
					t.Fatal(err)
				}
				if got := string(spsReadExactly(t, conn, 4)); got != "ping" {
					t.Fatalf("echo = %q", got)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func serveBoundReply(ln net.Listener, target string, bound []byte) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head != [3]byte{5, 1, 0} {
		return fmt.Errorf("unexpected greeting %x", head)
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head != [3]byte{5, 1, 0} {
		return fmt.Errorf("unexpected command %x", head)
	}
	dst, err := socks.ReadAddr(conn)
	if err != nil {
		return err
	}
	if dst.String() != target {
		return fmt.Errorf("CONNECT requested %s, want %s", dst, target)
	}
	origin, err := net.DialTimeout("tcp4", target, 3*time.Second)
	if err != nil {
		return err
	}
	defer origin.Close()
	if err := origin.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	reply := append([]byte{5, 0, 0}, bound...)
	if _, err := conn.Write(append(reply, "ready"...)); err != nil {
		return err
	}
	if _, err := io.CopyN(origin, conn, 4); err != nil {
		return err
	}
	_, err = io.CopyN(conn, origin, 4)
	return err
}
