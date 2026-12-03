package tcp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"goproxy/transport"
)

func TestTargetAddrMirrorsLocalPortUnlessLocked(t *testing.T) {
	svc := &Service{cfg: Config{LocalAddrs: []string{":33080", ":33081"}}}
	got := svc.targetAddr("192.0.2.1:0", "127.0.0.1:33081")
	if got != "192.0.2.1:33081" {
		t.Fatalf("targetAddr = %q", got)
	}

	svc.cfg.LockPort = true
	got = svc.targetAddr("192.0.2.1:22", "127.0.0.1:33081")
	if got != "192.0.2.1:22" {
		t.Fatalf("targetAddr locked = %q", got)
	}
}

func TestLocalWrappersDoNotLeakToPlainParent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		key      string
		compress bool
	}{
		{name: "encryption", key: "local-secret"},
		{name: "compression", compress: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := startPlainTCPEcho(t)
			svc, err := New(Config{
				LocalAddrs:  []string{"127.0.0.1:0"},
				LocalType:   "tcp",
				ParentAddrs: []string{target},
				ParentType:  "tcp",
				EncryptKey:  tc.key,
				Compress:    tc.compress,
				Timeout:     time.Second,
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
			dialer, err := transport.NewDialer(transport.Options{Type: "tcp", EncryptKey: tc.key, Compress: tc.compress, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dialer.Dial(ctx, svc.lners[0].Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			payload := []byte("wrapper-boundary")
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal(err)
			}
			if string(got) != string(payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
		})
	}
}

func startPlainTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestTCPHalfCloseDrainsOriginReply(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	deadline := time.Now().Add(5 * time.Second)
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(deadline)
		body, err := io.ReadAll(c)
		if err == nil {
			_, _ = c.Write(append([]byte("received after EOF: "), body...))
		}
	}()
	svc, err := New(Config{
		LocalAddrs: []string{"127.0.0.1:0"}, ParentAddrs: []string{target.Addr().String()},
		ParentType: "tcp", LBRetryTime: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTCP("tcp", nil, svc.lners[0].Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(deadline)
	if _, err := io.WriteString(client, "complete request"); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(client)
	if err != nil || string(body) != "received after EOF: complete request" {
		t.Fatalf("final reply %q, error %v", body, err)
	}
}
