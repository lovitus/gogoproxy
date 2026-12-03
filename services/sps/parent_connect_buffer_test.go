package sps

import (
	"bufio"
	"io"
	"net"
	"testing"
)

func TestHTTPConnectPreservesBufferedTunnelData(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		br := bufio.NewReader(server)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(server, "HTTP/1.1 200 Connection Established\r\n\r\npayload")
	}()

	conn, err := httpConnect(client, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("payload"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "payload" {
		t.Fatalf("payload = %q", got)
	}
}
