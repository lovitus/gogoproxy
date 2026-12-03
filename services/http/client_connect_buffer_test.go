package http

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"testing"
	"time"
)

func TestClientCONNECTPreservesBufferedTunnelData(t *testing.T) {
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
	conn, err := net.Dial("tcp", svc.listeners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\npayload", target.Addr(), target.Addr())
	if err := utilsWriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := nethttp.ReadResponse(br, &nethttp.Request{Method: nethttp.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != nethttp.StatusOK {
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

func utilsWriteString(w io.Writer, value string) error {
	_, err := io.WriteString(w, value)
	return err
}
