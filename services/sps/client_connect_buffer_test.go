package sps

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestSPSClientCONNECTPreservesBufferedTunnelData(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetErr := make(chan error, 1)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			targetErr <- err
			return
		}
		defer conn.Close()
		_, err = io.CopyN(conn, conn, int64(len("payload")))
		targetErr <- err
	}()

	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, LocalType: "tcp", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	conn, err := net.Dial("tcp", svc.lners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\npayload", target.Addr(), target.Addr())
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	got := make([]byte, len("payload"))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "payload" {
		t.Fatalf("payload = %q", got)
	}
	if err := <-targetErr; err != nil {
		t.Fatal(err)
	}
}
