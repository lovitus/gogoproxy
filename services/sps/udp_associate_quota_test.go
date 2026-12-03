package sps

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"goproxy/services/socks5"
	"goproxy/utils"
)

type udpQuotaHeaders map[string]string

func TestUDPAssociatePolicyQuotas(t *testing.T) {
	tcpOrigin, udpOrigin := startTestEcho(t), startTestUDPEcho(t)
	for _, service := range []string{"socks", "sps"} {
		for _, tc := range []struct{ field, other, peer, otherLimit string }{
			{"userconns", "ipconns", "member", "2"},
			{"ipconns", "userconns", "neighbour", "1"},
		} {
			t.Run(service+"/"+tc.field, func(t *testing.T) {
				open := udpQuotaClients(t, service, Config{})
				one := udpQuotaHeaders{tc.field: "1"}
				two := udpQuotaHeaders{tc.field: "2"}
				// Leave one handshake slot. The holder shares the peer's IP
				// in the first case and has a different username in the second.
				other := udpQuotaHeaders{tc.other: tc.otherLimit}

				holder := open("member", nil, one)
				packet, relay := cascadeUDPAssociate(t, holder)
				denied := open(tc.peer, other, one)
				udpQuotaRefusal(t, denied, requestSocksUDPAssociate(t, denied))
				// The loser held a different TCP slot before its UDP policy was refused.
				probe := open(tc.peer, other, other)
				probePacket, probeRelay := cascadeUDPAssociate(t, probe)
				cascadeUDPExchange(t, probePacket, probeRelay, udpOrigin, "released handshake slot")
				cascadeUDPExchange(t, packet, relay, udpOrigin, "original association")

				closeUDPQuotaControl(t, probe)
				closeUDPQuotaControl(t, holder)
				tcp := open(tc.peer, one)
				cascadeCommand(t, tcp, 1, tcpOrigin)
				late := open("member", nil, one)
				udpQuotaRefusal(t, late, requestSocksUDPAssociate(t, late))

				tight := open("member", two, one)
				udpQuotaRefusal(t, tight, requestSocksUDPAssociate(t, tight))
				// One TCP holder and this control fill a limit of two exactly.
				equal := open("member", two, two)
				packet, relay = cascadeUDPAssociate(t, equal)
				cascadeUDPExchange(t, packet, relay, udpOrigin, "last concurrent slot")
				udpQuotaTCPEcho(t, tcp)
			})
		}

		for _, tc := range []struct{ field, peer string }{
			{"userqps", "member"},
			{"ipqps", "neighbour"},
		} {
			t.Run(service+"/"+tc.field, func(t *testing.T) {
				// Real loopback I/O uses wall time. Discard a trial that straddled
				// a window and give the next trial a fresh service and full second.
				for trial := 0; trial < 3; trial++ {
					open := udpQuotaClients(t, service, Config{})
					if trial > 0 {
						time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
					}
					second := time.Now().Unix()
					tcp := open(tc.peer, udpQuotaHeaders{tc.field: "1"})
					cascadeCommand(t, tcp, 1, tcpOrigin) // TCP position 1

					// The established TCP tunnel already counts for this user and IP.
					// Leave exactly one slot for the control whose QPS check will fail.
					late := open(tc.peer, udpQuotaHeaders{"userconns": "2"}, udpQuotaHeaders{"ipconns": "2", tc.field: "1"})
					lateReply := requestSocksUDPAssociate(t, late)
					// The refusal consumed position 2. For ipqps the next user
					// differs, but still comes from the same loopback IP.
					raised := open("member", nil, udpQuotaHeaders{tc.field: "2"})
					raisedReply := requestSocksUDPAssociate(t, raised)
					wide := udpQuotaHeaders{tc.field: "8"}
					tight := open(tc.peer, wide, udpQuotaHeaders{tc.field: "3"}) // recheck position 4
					tightReply := requestSocksUDPAssociate(t, tight)
					equal := open(tc.peer, wide, udpQuotaHeaders{tc.field: "5"}) // reuse position 5
					packet, relay := cascadeUDPAssociate(t, equal)
					if time.Now().Unix() != second {
						continue
					}
					udpQuotaRefusal(t, late, lateReply)
					udpQuotaRefusal(t, raised, raisedReply)
					udpQuotaRefusal(t, tight, tightReply)
					cascadeUDPExchange(t, packet, relay, udpOrigin, "fifth QPS slot")
					udpQuotaTCPEcho(t, tcp)
					closeUDPQuotaControl(t, equal)
					// Both concurrent slots from the refusal must be free, and
					// the first QPS position in the new second must be reusable.
					time.Sleep(time.Until(time.Unix(second+1, 0)))
					probe := open(tc.peer,
						udpQuotaHeaders{"userconns": "2", tc.field: "1"},
						udpQuotaHeaders{"ipconns": "2", tc.field: "1"})
					probePacket, probeRelay := cascadeUDPAssociate(t, probe)
					cascadeUDPExchange(t, probePacket, probeRelay, udpOrigin, "released user and IP slots")
					return
				}
				t.Fatal("could not observe the admissions within a single QPS window")
			})
		}

		t.Run(service+"/delayed_QPS_recheck", func(t *testing.T) {
			one := udpQuotaHeaders{"userqps": "1", "ipqps": "1"}
			two := udpQuotaHeaders{"userqps": "2", "ipqps": "2"}
			for trial := 0; trial < 3; trial++ {
				open := udpQuotaClients(t, service, Config{AuthNoUser: true, Timeout: 5 * time.Second})
				if trial > 0 {
					time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
				}
				window := time.Now().Unix()
				// The anonymous method reply is sent after TCP quota admission.
				first := open("", two, one)
				second := open("", two, one)
				if time.Now().Unix() != window {
					requestSocksUDPAssociate(t, first)
					requestSocksUDPAssociate(t, second)
					continue
				}
				time.Sleep(time.Until(time.Unix(window+1, 0)))
				// Even an empty new window cannot convert old position 2 into 1.
				udpQuotaRefusal(t, second, requestSocksUDPAssociate(t, second))
				for _, limit := range []udpQuotaHeaders{one, two} {
					newTCP := open("", limit)
					cascadeCommand(t, newTCP, 1, tcpOrigin)
					udpQuotaTCPEcho(t, newTCP)
				}
				packet, relay := cascadeUDPAssociate(t, first)
				cascadeUDPExchange(t, packet, relay, udpOrigin, "original QPS position one")
				return
			}
			t.Fatal("could not place both initial admissions in the same QPS window")
		})

		t.Run(service+"/user_file_before_ip_file", func(t *testing.T) {
			dir := t.TempDir()
			users, ips := filepath.Join(dir, "users"), filepath.Join(dir, "ip.limit")
			if err := os.WriteFile(users, []byte("member:p:1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ips, []byte("127.0.0.1:1:0:\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			open := udpQuotaClients(t, service, Config{AuthFile: users, IPLimitFile: ips})
			api := udpQuotaHeaders{"userconns": "8", "ipconns": "1"}
			sharedIP := open("neighbour", api)
			cascadeCommand(t, sharedIP, 1, tcpOrigin)
			// This IP is already full. Both approvals for member select its
			// sole user-file slot, including when UDP returns an IP limit.
			member := open("member", nil, api)
			packet, relay := cascadeUDPAssociate(t, member)
			cascadeUDPExchange(t, packet, relay, udpOrigin, "file-authorized member")
			udpQuotaTCPEcho(t, sharedIP)
		})
	}
}

func TestEstablishedUDPControlCountsTowardLaterTCPConnectionLimit(t *testing.T) {
	tcpOrigin, udpOrigin := startTestEcho(t), startTestUDPEcho(t)
	for _, service := range []string{"socks", "sps"} {
		for _, tc := range []struct{ field, peer string }{
			{"userconns", "member"},
			{"ipconns", "neighbour"},
		} {
			t.Run(service+"/"+tc.field, func(t *testing.T) {
				// Leave the global limit unset to isolate the later identity limit.
				dial := udpQuotaDialer(t, service, Config{})
				control := dial("member", nil, nil)
				cascadeGreet(t, control, "member:p")
				packet, relay := cascadeUDPAssociate(t, control)
				cascadeUDPExchange(t, packet, relay, udpOrigin, "before limited CONNECT")

				connect := func() net.Conn {
					t.Helper()
					raw := dial(tc.peer, udpQuotaHeaders{tc.field: "1"})
					return fileLimitTunnel(t, raw, "socks", tcpOrigin, tc.peer)
				}
				if connect() != nil {
					t.Fatalf("%s=1 admitted a TCP echo while the UDP control was open", tc.field)
				}
				cascadeUDPExchange(t, packet, relay, udpOrigin, "after refused CONNECT")
				closeUDPQuotaControl(t, control)
				if connect() == nil {
					t.Fatalf("%s=1 refused the same TCP target after the UDP control closed", tc.field)
				}
			})
		}
	}
}

func udpQuotaClients(t *testing.T, service string, cfg Config) func(string, ...udpQuotaHeaders) net.Conn {
	t.Helper()
	dial := udpQuotaDialer(t, service, cfg)
	return func(user string, approvals ...udpQuotaHeaders) net.Conn {
		t.Helper()
		conn := dial(user, approvals...)
		var credentials string
		if user != "" {
			credentials = user + ":p"
		}
		cascadeGreet(t, conn, credentials)
		return conn
	}
}

// The two HTTP callbacks carry the same SOCKS target and service. Match them
// to the actual TCP peer and consume that peer's scripted approvals in order.
func udpQuotaDialer(t *testing.T, service string, cfg Config) func(string, ...udpQuotaHeaders) net.Conn {
	t.Helper()
	type script struct {
		user, pass string
		approvals  []udpQuotaHeaders
	}
	var mu sync.Mutex
	clients := make(map[string]*script)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		defer mu.Unlock()
		s := clients[q.Get("client_addr")]
		if s == nil || len(s.approvals) == 0 || q.Get("user") != s.user || q.Get("pass") != s.pass ||
			q.Get("service") != "socks" || q.Get("target") != "" || q.Get("ip") != "127.0.0.1" {
			t.Error("unexpected SOCKS quota callback")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for k, v := range s.approvals[0] {
			w.Header().Set(k, v)
		}
		s.approvals = s.approvals[1:]
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() {
		api.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, s := range clients {
			if len(s.approvals) != 0 {
				t.Errorf("%s missed %d authentication callbacks", s.user, len(s.approvals))
			}
		}
	})

	cfg.AuthURL, cfg.UDPEnabled = api.URL, true
	var addr string
	if service == "sps" {
		_, addr = startSPSTestService(t, cfg)
	} else {
		addr = freeTCPAddr(t)
		svc, err := socks5.New(socks5.Config{LocalType: "tcp", LocalAddrs: []string{addr},
			AuthURL: api.URL, AuthNoUser: cfg.AuthNoUser, AuthFile: cfg.AuthFile, IPLimitFile: cfg.IPLimitFile,
			UDPEnabled: true, Timeout: cfg.Timeout})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(svc.Stop)
		if err := svc.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	return func(user string, approvals ...udpQuotaHeaders) net.Conn {
		t.Helper()
		conn := cascadeDial(t, addr)
		var pass string
		if user != "" {
			pass = "p"
		}
		mu.Lock()
		clients[conn.LocalAddr().String()] = &script{user, pass, approvals}
		mu.Unlock()
		return conn
	}
}

func udpQuotaRefusal(t *testing.T, conn net.Conn, reply []byte) {
	t.Helper()
	want := []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(reply, want) {
		t.Fatalf("UDP ASSOCIATE reply = %x, want %x", reply, want)
	}
	udpQuotaEOF(t, conn)
}

// The peer EOF on a loopback UDP control follows the handler's deferred releases.
func closeUDPQuotaControl(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := utils.CloseWrite(conn); err != nil {
		t.Fatal(err)
	}
	udpQuotaEOF(t, conn)
}

func udpQuotaEOF(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("UDP control read %d bytes, error %v, want EOF", n, err)
	}
}

func udpQuotaTCPEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	const payload = "live TCP quota holder"
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := utils.WriteFull(conn, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	if got := spsReadExactly(t, conn, len(payload)); string(got) != payload {
		t.Fatalf("TCP echo = %q, want %q", got, payload)
	}
}
