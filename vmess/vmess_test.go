package vmess

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	singvmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const testUUID = "d342d11e-d424-4583-b36e-524ab1f0afa4"

var testPayload = []byte("hello-vmess!")

type echoHandler struct {
	destination chan M.Socksaddr
	err         chan error
}

func (h *echoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.destination <- destination
	data := make([]byte, len(testPayload))
	_, err := io.ReadFull(conn, data)
	if err == nil {
		_, err = conn.Write(data)
	}
	if onClose != nil {
		onClose(err)
	}
	h.err <- err
}

func (h *echoHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	err := errors.New("unexpected VMess UDP connection")
	_ = conn.Close()
	if onClose != nil {
		onClose(err)
	}
	h.err <- err
}

func (h *echoHandler) NewPacketEx(buffer *buf.Buffer, _ M.Socksaddr) {
	buffer.Release()
}

func TestDialInteroperatesWithSingVMessServer(t *testing.T) {
	tests := []struct {
		name     string
		security byte
	}{
		{name: "aes-gcm", security: SecurityAESGCM},
		{name: "chacha20-poly1305", security: SecurityChacha20Poly},
		{name: "none", security: SecurityNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := &echoHandler{destination: make(chan M.Socksaddr, 1), err: make(chan error, 1)}
			server := singvmess.NewService[string](handler)
			if err := server.UpdateUsers([]string{"test"}, []string{testUUID}, []int{0}); err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()
			serverErr := make(chan error, 1)
			go func() {
				serverErr <- server.NewConnection(context.Background(), serverRaw, M.ParseSocksaddr("127.0.0.1:12345"), nil)
			}()

			conn, err := Dial(clientRaw, "example.com:443", ClientConfig{UUID: testUUID, Security: tt.security})
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			payload := testPayload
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
			if destination := <-handler.destination; destination.String() != "example.com:443" {
				t.Fatalf("destination = %s", destination)
			}
			if err := <-handler.err; err != nil {
				t.Fatal(err)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDialRejectsInvalidParameters(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, err := Dial(client, "missing-port", ClientConfig{UUID: testUUID}); err == nil {
		t.Fatal("expected invalid target error")
	}
	if _, err := Dial(client, "example.com:443", ClientConfig{UUID: testUUID, Security: 99}); err == nil {
		t.Fatal("expected unsupported security error")
	}
	for _, target := range []string{
		"example.com:0",
		"example.com:443junk",
		strings.Repeat("a", 256) + ":443",
	} {
		if _, err := Dial(client, target, ClientConfig{UUID: testUUID}); err == nil {
			t.Fatalf("Dial(%q) succeeded", target)
		}
	}
	if _, err := Dial(nil, "example.com:443", ClientConfig{UUID: testUUID}); err == nil {
		t.Fatal("Dial(nil) succeeded")
	}
}
