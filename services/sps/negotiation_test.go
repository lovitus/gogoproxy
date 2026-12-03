package sps

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestSPSRejectsUnadvertisedAuthenticationMethod(t *testing.T) {
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, LocalType: "tcp", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	conn, err := net.Dial("tcp", svc.lners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	if response[0] != 0x05 || response[1] != 0xff {
		t.Fatalf("response = %x", response)
	}
}

func TestSPSRejectsZeroLengthRFC1929Credentials(t *testing.T) {
	svc, err := New(Config{
		LocalAddrs: []string{"127.0.0.1:0"},
		LocalType:  "tcp",
		Timeout:    time.Second,
		AuthPairs:  []string{"user:pass"},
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

	for _, authRequest := range [][]byte{{0x01, 0x00}, {0x01, 0x01, 'u', 0x00}} {
		conn, err := net.Dial("tcp", svc.lners[0].Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		method := make([]byte, 2)
		if _, err := io.ReadFull(conn, method); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if _, err := conn.Write(authRequest); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		result := make([]byte, 2)
		if _, err := io.ReadFull(conn, result); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		_ = conn.Close()
		if result[0] != 0x01 || result[1] == 0x00 {
			t.Fatalf("auth request %x returned %x", authRequest, result)
		}
	}
}
