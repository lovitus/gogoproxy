package utils

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"
)

var (
	_ io.WriterTo   = (*ReaderConn)(nil)
	_ io.ReaderFrom = (*ReaderConn)(nil)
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

func TestReaderConnWriteToPreservesPrefixAndStream(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wrapDest func(*bytes.Buffer) io.Writer
	}{
		{name: "ReaderFromDest", wrapDest: func(b *bytes.Buffer) io.Writer { return b }},
		{name: "PlainWriterDest", wrapDest: func(b *bytes.Buffer) io.Writer { return writerOnly{b} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() {
				_, _ = server.Write([]byte("header\nbuffered-prefix|"))
				_, _ = server.Write([]byte("subsequent-stream-bytes"))
				_ = server.Close()
			}()
			br := bufio.NewReader(client)
			if _, err := br.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			rc := &ReaderConn{Conn: client, Reader: br}
			var dst bytes.Buffer
			n, err := io.Copy(tc.wrapDest(&dst), rc)
			if err != nil {
				t.Fatalf("io.Copy: %v", err)
			}
			want := "buffered-prefix|subsequent-stream-bytes"
			if n != int64(len(want)) || dst.String() != want {
				t.Fatalf("copied (%d, %q), want (%d, %q)", n, dst.String(), len(want), want)
			}
		})
	}
}

func TestReaderConnWriteToNestedBufferedProxyRequest(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = server.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\noptimistic-"))
		_, _ = server.Write([]byte("stream-tail"))
		_ = server.Close()
	}()
	br0 := bufio.NewReader(client)
	br2, err := BufferedProxyRequest(br0, ProxyHeaderLimit)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.ReadRequest(br2)
	if err != nil {
		t.Fatal(err)
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	rc := &ReaderConn{Conn: client, Reader: br2}
	var dst bytes.Buffer
	n, err := io.Copy(&dst, rc)
	if err != nil {
		t.Fatalf("io.Copy: %v", err)
	}
	want := "optimistic-stream-tail"
	if n != int64(len(want)) || dst.String() != want {
		t.Fatalf("copied (%d, %q), want (%d, %q)", n, dst.String(), len(want), want)
	}
}

type readerFromSpyConn struct {
	net.Conn
	called bool
}

func (c *readerFromSpyConn) ReadFrom(r io.Reader) (int64, error) {
	c.called = true
	return io.Copy(writerOnly{c.Conn}, r)
}

func TestReaderConnReadFromDelegationAndFallback(t *testing.T) {
	t.Run("Fallback", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		rc := &ReaderConn{Conn: client, Reader: client}
		want := "fallback-readfrom-payload"
		done := make(chan []byte, 1)
		go func() {
			data, _ := io.ReadAll(server)
			done <- data
		}()
		n, err := io.Copy(rc, readerOnly{bytes.NewBufferString(want)})
		_ = client.Close()
		if err != nil {
			t.Fatalf("io.Copy: %v", err)
		}
		got := string(<-done)
		if n != int64(len(want)) || got != want {
			t.Fatalf("copied (%d, %q), want (%d, %q)", n, got, len(want), want)
		}
	})

	t.Run("DelegateReaderFrom", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		spy := &readerFromSpyConn{Conn: client}
		rc := &ReaderConn{Conn: spy, Reader: spy}
		want := "delegated-readfrom-payload"
		done := make(chan []byte, 1)
		go func() {
			data, _ := io.ReadAll(server)
			done <- data
		}()
		n, err := io.Copy(rc, readerOnly{bytes.NewBufferString(want)})
		_ = client.Close()
		if err != nil {
			t.Fatalf("io.Copy: %v", err)
		}
		got := string(<-done)
		if !spy.called {
			t.Fatal("expected ReaderConn.ReadFrom to delegate to underlying io.ReaderFrom")
		}
		if n != int64(len(want)) || got != want {
			t.Fatalf("copied (%d, %q), want (%d, %q)", n, got, len(want), want)
		}
	})
}

func TestReaderConnTCPLoopbackWriteToAndReadFrom(t *testing.T) {
	dialPair := func(t *testing.T) (net.Conn, net.Conn) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				accepted <- c
			}
		}()
		cli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		srv := <-accepted
		t.Cleanup(func() {
			_ = cli.Close()
			_ = srv.Close()
		})
		return cli, srv
	}

	inClient, inServer := dialPair(t)
	outClient, outServer := dialPair(t)

	body := bytes.Repeat([]byte("0123456789abcdef"), 8*1024) // 128 KiB
	go func() {
		_, _ = inClient.Write([]byte("handshake\nprefix:"))
		_, _ = inClient.Write(body)
		_ = inClient.Close()
	}()

	br := bufio.NewReader(inServer)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	src := &ReaderConn{Conn: inServer, Reader: br}
	dst := &ReaderConn{Conn: outClient, Reader: outClient}

	received := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(outServer)
		received <- data
	}()

	n, err := io.Copy(dst, src)
	_ = outClient.Close()
	if err != nil {
		t.Fatalf("io.Copy TCP ReaderConn->ReaderConn: %v", err)
	}
	want := append([]byte("prefix:"), body...)
	got := <-received
	if n != int64(len(want)) || !bytes.Equal(got, want) {
		t.Fatalf("transferred %d bytes (got %d), want %d", n, len(got), len(want))
	}
}
