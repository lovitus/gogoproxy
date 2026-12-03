package utils

import (
	"bufio"
	"io"
	"net"
	"testing"
)

func TestReaderConnPreservesBufferedBytes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = server.Write([]byte("header\npayload"))
	}()
	br := bufio.NewReader(client)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	conn := &ReaderConn{Conn: client, Reader: br}
	got := make([]byte, len("payload"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "payload" {
		t.Fatalf("payload = %q", got)
	}
}
