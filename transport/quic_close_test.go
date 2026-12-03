package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

type testQUICStream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

func TestQUICStreamShutdown(t *testing.T) {
	cert, key := testWSSCertificate(t)
	opts := Options{Type: "quic", CertBytes: cert, KeyBytes: key}
	for _, name := range []string{"server-tail", "client-tail", "legacy-reader", "blocked-writer", "bound-source", "idle-before-stream"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			serverOpts := opts
			if name == "idle-before-stream" {
				serverOpts.Timeout = 350 * time.Millisecond
			}
			factory, err := NewListener(serverOpts)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := factory.Listen(ctx, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var client testQUICStream
			if name == "legacy-reader" || name == "idle-before-stream" {
				cfg, err := LoadTLSClientConfig("", "", cert, key, false)
				if err != nil {
					t.Fatal(err)
				}
				cfg.NextProtos = []string{"goproxy-quic"}
				raw, err := quic.DialAddr(ctx, listener.Addr().String(), cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.CloseWithError(0, "test finished")
				if name == "idle-before-stream" {
					select {
					case <-raw.Context().Done():
						var appErr *quic.ApplicationError
						if err := context.Cause(raw.Context()); !errors.As(err, &appErr) || !appErr.Remote || appErr.ErrorCode != 1 {
							t.Fatalf("expected admission timeout from the listener, got %v", err)
						}
					case <-ctx.Done():
						t.Fatal("connection with no application stream outlived its admission deadline")
					}
					return
				}
				client, err = raw.OpenStreamSync(ctx)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				clientOpts := opts
				if name == "bound-source" {
					if runtime.GOOS != "linux" {
						t.Skip("uses a second address in the Linux loopback /8")
					}
					clientOpts.LocalIP = "127.0.0.2"
				}
				dialer, err := NewDialer(clientOpts)
				if err != nil {
					t.Fatal(err)
				}
				client, err = dialer.Dial(ctx, listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
			}
			_ = client.SetDeadline(deadline)
			if _, err := client.Write([]byte{'q'}); err != nil {
				t.Fatal(err)
			}
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			_ = server.SetDeadline(deadline)
			var marker [1]byte
			if _, err := io.ReadFull(server, marker[:]); err != nil || marker[0] != 'q' {
				t.Fatalf("server did not receive the application request: %v", err)
			}
			if name == "bound-source" {
				if got := server.RemoteAddr().(*net.UDPAddr).IP.String(); got != "127.0.0.2" {
					t.Fatalf("QUIC listener observed source %s", got)
				}
				return
			}
			if name == "blocked-writer" {
				type writeResult struct {
					n   int
					err error
				}
				payload := bytes.Repeat([]byte{'r'}, 16<<20)
				written := make(chan writeResult, 1)
				go func() {
					n, err := server.Write(payload)
					written <- writeResult{n, err}
				}()
				// Seeing the first byte proves the write has started. The
				// unread remainder exceeds the peer's receive window.
				if _, err := io.ReadFull(client, marker[:]); err != nil || marker[0] != payload[0] {
					t.Fatalf("first byte of blocked write: %q, %v", marker, err)
				}
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
				select {
				case r := <-written:
					if r.err == nil || r.n < 1 || r.n >= len(payload) || ctx.Err() != nil {
						t.Fatalf("blocked write at Close returned %d, %v", r.n, r.err)
					}
					got, err := io.ReadAll(io.LimitReader(client, int64(r.n)))
					if err != nil || !bytes.Equal(got, payload[1:r.n]) {
						t.Fatalf("peer received %d of %d accepted bytes, %v", len(got)+1, r.n, err)
					}
				case <-ctx.Done():
					t.Fatal("writer remained blocked after Close")
				}
				return
			}
			sender, receiver := server.(*quicConn), io.Reader(client)
			if name == "client-tail" {
				sender, receiver = client.(*quicConn), server
			}
			payload := bytes.Repeat([]byte("final segment/"), 4096)
			if n, err := sender.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("final write: %d, %v", n, err)
			}
			if err := sender.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(io.LimitReader(receiver, int64(len(payload)+1)))
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("read after sender closed: %d of %d bytes, %v", len(got), len(payload), err)
			}
			if name != "legacy-reader" {
				select {
				case <-sender.conn.Context().Done():
				case <-ctx.Done():
					t.Fatal("QUIC session remained open after the peer consumed EOF")
				}
			}
		})
	}
}

func TestQUICDialerFinalWriteToLegacyListener(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cert, key := testWSSCertificate(t)
	opts := Options{Type: "quic", CertBytes: cert, KeyBytes: key}
	cfg, err := proxyServerTLSConfig(opts)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NextProtos = []string{"goproxy-quic"}
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dialer, err := NewDialer(opts)
	if err != nil {
		t.Fatal(err)
	}
	client, err := dialer.Dial(ctx, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.CloseWithError(0, "test finished")
	deadline, _ := ctx.Deadline()
	_ = client.SetDeadline(deadline)
	payload := bytes.Repeat([]byte("upload to legacy peer"), 2048)
	if n, err := client.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("final write: %d, %v", n, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	stream, err := peer.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetReadDeadline(deadline)
	got, err := io.ReadAll(io.LimitReader(stream, int64(len(payload)+1)))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("legacy listener read %d of %d bytes, %v", len(got), len(payload), err)
	}
}
