package sps

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/services/socks5"
	"goproxy/ss"
	"goproxy/utils"
)

func TestUDPSharesTotalBandwidthWithTCP(t *testing.T) {
	const size = 512 // Half a second at the advertised 1024 bytes/second.
	for _, tc := range []struct{ service, header, tcpUser, udpUser, spsFlag string }{
		{"socks", "userTotalRate", "member", "member", "0"},
		{"sps", "ipTotalRate", "first", "second", "1"},
		{"ssudp", "portTotalRate", "first", "", "1"},
	} {
		t.Run(tc.service+"/"+tc.header, func(t *testing.T) {
			var calls atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				user := tc.udpUser
				if call == 1 {
					user = tc.tcpUser
				}
				q := r.URL.Query()
				if q.Get("user") != user || q.Get("service") != "socks" || q.Get("sps") != tc.spsFlag {
					t.Error("unexpected identity or service at the authentication endpoint")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				// Only the second approval for UDP ASSOCIATE carries its bandwidth policy.
				if call != 2 || tc.service == "ssudp" {
					w.Header().Set(tc.header, "1024")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(api.Close)

			var addr string
			var packet net.PacketConn
			var relay *net.UDPAddr
			cfg := Config{UDPEnabled: true, AuthNoUser: tc.service == "ssudp", AuthURL: api.URL, Timeout: 6 * time.Second}
			switch tc.service {
			case "socks":
				addr = freeTCPAddr(t)
				service, err := socks5.New(socks5.Config{LocalAddrs: []string{addr}, LocalType: "tcp",
					UDPEnabled: true, AuthURL: api.URL, Timeout: 6 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(service.Stop)
				if err := service.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "sps":
				_, addr = startSPSTestService(t, cfg)
			case "ssudp":
				packet, relay = startSSUDPPolicyClient(t, cfg)
				addr = relay.String()
			}
			tcp := cascadeDial(t, addr)
			cascadeGreet(t, tcp, tc.tcpUser+":p")
			cascadeCommand(t, tcp, 1, startTestEcho(t))
			if tc.service != "ssudp" {
				control := cascadeDial(t, addr)
				cascadeGreet(t, control, tc.udpUser+":p")
				packet, relay = cascadeUDPAssociate(t, control)
			}

			origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			target := origin.LocalAddr().String()
			query := bytes.Repeat([]byte("q"), size)
			answer := bytes.Repeat([]byte("a"), size)
			wire := socksUDPDatagram(t, target, query)
			if tc.service == "ssudp" {
				wire, err = ss.PacketWithAddr(target, query)
				if err != nil {
					t.Fatal(err)
				}
			}
			started := time.Now()
			deadline := started.Add(7 * time.Second)
			for _, set := range []func(time.Time) error{tcp.SetDeadline, origin.SetDeadline, packet.SetDeadline} {
				if err := set(deadline); err != nil {
					t.Fatal(err)
				}
			}
			spendBurst := func() {
				t.Helper()
				if err := utils.WriteFull(tcp, query); err != nil {
					t.Fatal(err)
				}
				var echo [size]byte
				if _, err := io.ReadFull(tcp, echo[:]); err != nil || !bytes.Equal(echo[:], query) {
					t.Fatalf("TCP control exchange failed: %v", err)
				}
			}
			spendBurst()
			if _, err := packet.WriteTo(wire, relay); err != nil {
				t.Fatal(err)
			}
			var buf [2048]byte
			n, peer, err := origin.ReadFrom(buf[:])
			if err != nil || !bytes.Equal(buf[:n], query) {
				t.Fatalf("UDP origin did not receive the complete request: %v", err)
			}
			atOrigin := time.Since(started)
			// Empty the budget again, independently of how long the upload took.
			spendBurst()
			replyStarted := time.Now()
			if _, err := origin.WriteTo(answer, peer); err != nil {
				t.Fatal(err)
			}
			n, from, err := packet.ReadFrom(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			var replyTarget string
			var payload []byte
			if tc.service == "ssudp" {
				replyTarget, payload, err = ss.SplitPacket(buf[:n])
			} else {
				replyTarget, payload, err = splitSocksUDPPacket(buf[:n])
			}
			if err != nil || from.String() != relay.String() || replyTarget != target || !bytes.Equal(payload, answer) {
				t.Fatalf("incorrect UDP reply from %v for %q: %v", from, replyTarget, err)
			}
			if replyTime := time.Since(replyStarted); atOrigin < 400*time.Millisecond || replyTime < 400*time.Millisecond {
				t.Errorf("shared 1024 B/s budget: UDP upload took %s and separately timed download took %s", atOrigin, replyTime)
			}
			wantCalls := int32(3)
			if tc.service == "ssudp" {
				wantCalls = 2
			}
			if got := calls.Load(); got != wantCalls {
				t.Fatalf("authentication calls = %d, want %d", got, wantCalls)
			}
		})
	}
}
