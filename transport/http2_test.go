package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestH2StreamConnReadDeadlineUnblocksRead(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn := &h2StreamConn{reader: left, writer: left}
	if err := conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err := conn.Read(make([]byte, 1))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read error = %v, want deadline exceeded", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("read deadline did not promptly unblock Read")
	}
}

func TestH2CBlockedWriteAndListenerShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	f, err := NewListener(Options{Type: "h2c"})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := f.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	wire, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	deadline, _ := ctx.Deadline()
	_ = wire.SetDeadline(deadline)
	fr := http2.NewFramer(wire, wire)
	if _, err := io.WriteString(wire, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1}); err != nil {
		t.Fatal(err)
	}
	open := func(id uint32) net.Conn {
		t.Helper()
		var block bytes.Buffer
		encoder := hpack.NewEncoder(&block)
		for _, field := range []hpack.HeaderField{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "origin.example:443"}} {
			if err := encoder.WriteField(field); err != nil {
				t.Fatal(err)
			}
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	receiveByte := func(id uint32, want byte) {
		t.Helper()
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					if err := fr.WriteSettingsAck(); err != nil {
						t.Fatal(err)
					}
				}
			case *http2.DataFrame:
				if f.StreamID == id && bytes.Equal(f.Data(), []byte{want}) {
					return
				}
				t.Fatalf("unexpected HTTP/2 DATA on stream %d (%d bytes)", f.StreamID, len(f.Data()))
			}
		}
	}
	first := open(1)
	done := make(chan error, 1)
	go func() {
		_, err := first.Write(bytes.Repeat([]byte("a"), 64<<10))
		done <- err
	}()
	receiveByte(1, 'a') // The peer has consumed the entire stream window.
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("flow-controlled write completed without additional credit")
		}
	case <-ctx.Done():
		t.Fatal("cancelled stream did not release its writer")
	}
	second := open(3)
	if _, err := second.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	receiveByte(3, 'b')
	second.Close()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := fr.ReadFrame()
		if err == nil {
			continue
		}
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("listener close did not release the HTTP/2 socket: %v", err)
		}
		break
	}
}

func TestH2StreamConnClearedDeadlineDoesNotCloseStream(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn := &h2StreamConn{reader: left, writer: left}
	if err := conn.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	done := make(chan error, 1)
	go func() {
		_, err := right.Write([]byte("x"))
		done <- err
	}()
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("cleared deadline closed stream: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
