package tunnel_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"goproxy/services/tunnel"
	"goproxy/services/tunnel2"
)

type tunnelService interface {
	Start(context.Context) error
	Stop()
}

func TestKCPRouteRestartsWithActiveConnection(t *testing.T) {
	for _, family := range []string{"mux", "multi"} {
		t.Run(family, func(t *testing.T) {
			origin, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			guard, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			entry := guard.Addr().String()
			defer guard.Close()
			packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			bridge := packet.LocalAddr().String()
			defer packet.Close()
			routes := []string{"tcp://" + entry + "@" + origin.Addr().String()}
			must := func(s tunnelService, err error) tunnelService {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			const timeout = 5 * time.Second
			var services []tunnelService
			if family == "mux" {
				services = []tunnelService{
					must(tunnel.NewBridge(tunnel.BridgeConfig{ListenAddr: bridge, LocalType: "kcp", Timeout: timeout})),
					must(tunnel.NewClient(tunnel.ClientConfig{BridgeAddr: bridge, ParentType: "kcp", Timeout: timeout})),
					must(tunnel.NewServer(tunnel.ServerConfig{BridgeAddr: bridge, ParentType: "kcp", Rules: routes, Timeout: timeout})),
				}
			} else {
				_, port, err := net.SplitHostPort(bridge)
				if err != nil {
					t.Fatal(err)
				}
				services = []tunnelService{
					must(tunnel2.NewBridge(tunnel2.BridgeConfig{ListenAddr: bridge, LocalType: "kcp", Timeout: timeout})),
					must(tunnel2.NewClient(tunnel2.ClientConfig{BridgeAddr: ":" + port, ParentType: "kcp", Timeout: timeout})),
					must(tunnel2.NewServer(tunnel2.ServerConfig{BridgeAddr: ":" + port, ParentType: "kcp", Rules: routes, Timeout: timeout})),
				}
			}
			for _, s := range services {
				t.Cleanup(s.Stop)
			}
			_ = guard.Close()
			_ = packet.Close()
			for cycle := 1; cycle <= 2; cycle++ {
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				for _, s := range services {
					if err := s.Start(ctx); err != nil {
						t.Fatalf("start cycle %d: %v", cycle, err)
					}
				}
				client, err := net.DialTimeout("tcp", entry, timeout)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(timeout))
				var challenge, got [64]byte
				rand.Read(challenge[:])
				if _, err := client.Write(challenge[:]); err != nil {
					t.Fatal(err)
				}
				_ = origin.(*net.TCPListener).SetDeadline(time.Now().Add(timeout))
				peer, err := origin.Accept()
				if err != nil {
					t.Fatalf("origin accept on cycle %d: %v", cycle, err)
				}
				defer peer.Close()
				_ = peer.SetDeadline(time.Now().Add(timeout))
				if _, err := io.ReadFull(peer, got[:]); err != nil || got != challenge {
					t.Fatalf("origin request on cycle %d: %v", cycle, err)
				}
				reply := []byte("reply-" + family)
				if _, err := peer.Write(reply); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(client, got[:len(reply)]); err != nil || !bytes.Equal(got[:len(reply)], reply) {
					t.Fatalf("client reply on cycle %d: %v", cycle, err)
				}
				if cycle == 1 {
					start := make(chan struct{})
					var callers sync.WaitGroup
					for _, s := range services {
						for range 2 {
							callers.Go(func() {
								<-start
								s.Stop()
							})
						}
					}
					close(start)
					cancel()
					callers.Wait()
				} else {
					for i := len(services) - 1; i >= 0; i-- {
						services[i].Stop()
					}
					cancel()
				}
				for _, socket := range []net.Conn{client, peer} {
					_ = socket.SetReadDeadline(time.Now().Add(time.Second))
					if n, err := socket.Read(got[:]); n != 0 || !errors.Is(err, io.EOF) {
						t.Fatalf("connection after stop on cycle %d: read %d, %v", cycle, n, err)
					}
					_ = socket.Close()
				}
			}
		})
	}
}
