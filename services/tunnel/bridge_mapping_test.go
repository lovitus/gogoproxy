package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
	"goproxy/utils"
)

func TestBridgeKeepsStreamsOnTheirRegisteredMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		p2p  bool
	}{{"relay", false}, {"direct-and-relay", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			bridge, err := NewBridge(BridgeConfig{ListenAddr: "127.0.0.1:0", LocalType: "tcp", P2P: tc.p2p})
			if err != nil {
				t.Fatal(err)
			}
			if err := bridge.Start(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(bridge.Stop)
			register := func(role byte, fields ...string) *smux.Session {
				t.Helper()
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", bridge.ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				if err := writeFields(conn, []byte{role}, fields...); err != nil {
					t.Fatal(err)
				}
				newMux := smux.Client
				if role == clientRole {
					newMux = smux.Server
				}
				mux, err := newMux(conn, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = mux.Close() })
				return mux
			}
			client := register(clientRole, "mapping-test-1")
			a := register(serverRole, "mapping-test", "A")
			b := register(serverRole, "mapping-test", "B")

			// Echo the exact header plus the application byte. A wrongly
			// forwarded header therefore produces a reply at its sender.
			var echoes sync.WaitGroup
			echoes.Go(func() {
				for {
					stream, err := client.AcceptStream()
					if err != nil {
						return
					}
					echoes.Go(func() {
						defer stream.Close()
						_ = stream.SetDeadline(deadline)
						var packet bytes.Buffer
						if _, err := readStreamHeader(io.TeeReader(stream, &packet)); err != nil {
							return
						}
						if _, err := io.CopyN(&packet, stream, 1); err == nil {
							_ = utils.WriteFull(stream, packet.Bytes())
						}
					})
				}
			})
			t.Cleanup(func() { _ = client.Close(); echoes.Wait() })
			exchange := func(sender *smux.Session, id, destination string, accepted bool) {
				t.Helper()
				stream, err := sender.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Close()
				_ = stream.SetDeadline(deadline)
				var request bytes.Buffer
				if err := writeFields(&request, nil, "flow", destination, id); err != nil {
					t.Fatal(err)
				}
				request.WriteByte(0xa1)
				if err := utils.WriteFull(stream, request.Bytes()); err != nil {
					t.Fatal(err)
				}
				reply := make([]byte, request.Len())
				n, err := io.ReadFull(stream, reply)
				if accepted {
					if err != nil || !bytes.Equal(reply, request.Bytes()) {
						t.Fatalf("%s mapping %s lost its header or payload: %d bytes, %v", destination, id, n, err)
					}
				} else if n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("%s mapping %s returned %d bytes, %v; want EOF", destination, id, n, err)
				}
			}
			exchange(a, "A", "tcp:127.0.0.1:1234", true)
			exchange(b, "B", "udp:127.0.0.1:1234", true)
			exchange(a, "B", "tcp:127.0.0.1:1234", false)
			exchange(b, "A", "p2t:127.0.0.1:1234", false)
			exchange(a, "A", "p2t:127.0.0.1:1234", tc.p2p)
			exchange(b, "B", "tcp::1234", true)
			if !tc.p2p {
				return
			}

			control := func(flow, target string) (*smux.Stream, []byte) {
				t.Helper()
				stream, err := a.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = stream.Close() })
				_ = stream.SetDeadline(deadline)
				var packet bytes.Buffer
				if err := writeFields(&packet, nil, flow, "p2t:"+target, "A"); err != nil {
					t.Fatal(err)
				}
				packet.WriteByte(0x7f)
				return stream, packet.Bytes()
			}
			first, firstPacket := control("first", "127.0.0.1:1234")
			second, secondPacket := control("second", "127.0.0.1:5678")
			split := len(firstPacket) - 2
			if err := utils.WriteFull(first, firstPacket[:split]); err != nil {
				t.Fatal(err)
			}
			if err := utils.WriteFull(second, secondPacket); err != nil {
				t.Fatal(err)
			}
			exchange(a, "A", "tcp:127.0.0.1:9012", true)
			_ = second.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			var early [1]byte
			var timeout net.Error
			if n, err := second.Read(early[:]); n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Fatalf("later direct control completed before the first header: %d bytes, %v", n, err)
			}
			_ = second.SetReadDeadline(deadline)
			if err := utils.WriteFull(first, firstPacket[split:]); err != nil {
				t.Fatal(err)
			}
			for _, flow := range []struct {
				stream *smux.Stream
				packet []byte
			}{{first, firstPacket}, {second, secondPacket}} {
				reply := make([]byte, len(flow.packet))
				if _, err := io.ReadFull(flow.stream, reply); err != nil || !bytes.Equal(reply, flow.packet) {
					t.Fatalf("ordered direct header or application byte lost: %v", err)
				}
			}
		})
	}
}
