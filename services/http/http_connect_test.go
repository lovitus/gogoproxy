package http

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"testing"
)

func TestHTTPConnectAuthPreservesBufferedTunnelData(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverErr := make(chan error, 1)
	go func() {
		br := bufio.NewReader(server)
		var request strings.Builder
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			request.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		wantAuth := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
		if !strings.Contains(request.String(), wantAuth) {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		_, err := io.WriteString(server, "HTTP/1.1 200 Connection Established\r\n\r\npayload")
		serverErr <- err
	}()

	conn, err := httpConnectAuth(client, "example.com:443", "u", "p")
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
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}
