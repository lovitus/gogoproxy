package cmd

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v4"
)

// Linux routes the whole of 127/8 on loopback, so the four RFC 5780
// endpoints can have genuinely distinct addresses without interface changes.
func TestNATBehaviorWithChangingUDPSource(t *testing.T) {
	const original = 41000
	for _, tc := range []struct {
		name, filter       string
		second, third      int
		mapping, filtering string
		failure            string
	}{
		{"both-changed", "open", original, original, "endpoint independent", "endpoint independent", ""},
		{"port-changed", "port", 41001, 41001, "address dependent", "address dependent", ""},
		{"both-filtered", "drop", 41001, 41002, "address and port dependent", "address and port dependent", ""},
		{"unchanged-source", "unchanged", original, original, "endpoint independent", "unknown", "response address"},
		{"partially-changed-source", "partial", original, original, "endpoint independent", "unknown", "response address"},
		{"binding-error", "error", original, original, "endpoint independent", "unknown", "420"},
		{"second-mapping-unanswered", "open", 0, 0, "unknown", "endpoint independent", "timeout"},
		{"third-mapping-unanswered", "port", 41001, 0, "unknown", "address dependent", "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sockets []*net.UDPConn
			var workers sync.WaitGroup
			defer func() {
				for _, socket := range sockets {
					_ = socket.Close()
				}
				workers.Wait()
			}()
			bind := func(ip string, port int) int {
				t.Helper()
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
				if err != nil {
					t.Fatal(err)
				}
				sockets = append(sockets, c)
				return c.LocalAddr().(*net.UDPAddr).Port
			}
			firstPort := bind("127.0.0.1", 0)
			bind("127.0.0.2", firstPort)
			otherPort := bind("127.0.0.2", 0)
			bind("127.0.0.1", otherPort)
			other := &stun.OtherAddress{IP: net.ParseIP("127.0.0.2"), Port: otherPort}
			var alternateContacted atomic.Bool
			for index, socket := range sockets {
				workers.Go(func() {
					var buf [1500]byte
					for {
						n, peer, err := socket.ReadFromUDP(buf[:])
						if err != nil {
							if !errors.Is(err, net.ErrClosed) {
								t.Error(err)
							}
							return
						}
						req := &stun.Message{Raw: buf[:n]}
						if req.Decode() != nil || req.Type != stun.BindingRequest {
							t.Error("invalid binding request")
							return
						}
						id := stun.NewTransactionIDSetter(req.TransactionID)
						writer, port := socket, original
						if index == 1 || index == 2 {
							alternateContacted.Store(true)
							port = []int{0, tc.second, tc.third}[index]
						}
						change, err := req.Get(stun.AttrChangeRequest)
						if err == nil {
							if index != 0 || len(change) != 4 {
								t.Error("invalid change request")
								return
							}
							switch tc.filter {
							case "open":
								writer = sockets[2]
							case "port":
								// Contacting the alternate IP opens an address-dependent filter.
								if binary.BigEndian.Uint32(change) == 2 {
									writer = sockets[3]
								} else if alternateContacted.Load() {
									writer = sockets[2]
								} else {
									continue
								}
							case "drop":
								continue
							case "partial":
								writer = sockets[3]
							case "unchanged":
							case "error":
								resp := stun.MustBuild(id, stun.BindingError, stun.CodeUnknownAttribute)
								if _, err := writer.WriteToUDP(resp.Raw, peer); err != nil {
									t.Error(err)
								}
								continue
							}
						}
						if port != 0 {
							resp := stun.MustBuild(id, stun.BindingSuccess, other,
								&stun.XORMappedAddress{IP: net.ParseIP("192.0.2.10"), Port: port})
							if _, err := writer.WriteToUDP(resp.Raw, peer); err != nil {
								t.Error(err)
								return
							}
						}
					}
				})
			}
			result, err := detectNATType(sockets[0].LocalAddr().String(), 350*time.Millisecond)
			if result.mapping != tc.mapping || result.filtering != tc.filtering || result.external != "192.0.2.10:41000" {
				t.Fatalf("mapping %q, filtering %q, external %q, err %v", result.mapping, result.filtering, result.external, err)
			}
			switch tc.failure {
			case "":
				if err != nil {
					t.Fatal(err)
				}
			case "timeout":
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expected a mapping timeout, got %v", err)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), tc.failure) || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expected %q, got %v", tc.failure, err)
				}
			}
		})
	}
}
