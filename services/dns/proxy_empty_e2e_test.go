package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"goproxy/utils"
)

func TestDNSProxyEmptyE2E(t *testing.T) {
	const timeout = 2 * time.Second
	emptyDatagram := "zero bytes"
	if runtime.GOOS == "darwin" {
		emptyDatagram = "single NUL"
	}
	for _, tc := range []struct {
		name, first, second, want string
		wildcard                  bool
	}{
		{"default/all-empty", "empty", "empty", emptyDatagram, false},
		{"default/no-destination", "empty", "empty", "zero bytes", false},
		{"default/all-errors", "EOF", "EOF", "silence", false},
		{"default/error-before-empty", "EOF", "empty", "silence", false},
		{"default/error-after-empty", "empty", "EOF", "silence", false},
		{"default/empty-and-connect-timeout", "empty", "CONNECT timeout", "silence", false},
		{"default/error-after-window", "empty", "hold", emptyDatagram, false},
		{"default/answer-after-error", "EOF", "answer", "answer", false},
		{"default/answer-after-handshake-deadline", "empty", "late answer", "answer", false},
		{"default/stop-during-read", "hold", "partial answer", "stopped", false},
		{"wildcard/all-empty", "empty", "empty", "silence", true},
		{"wildcard/error-after-empty", "empty", "EOF", "silence", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.name == "default/no-destination" && runtime.GOOS != "darwin" {
				t.Skip("Darwin receive-side destination control")
			}
			deadline := time.Now().Add(8 * time.Second)
			cfg := Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentProto: "http", ParentType: "tcp", DefaultMode: "proxy", Timeout: timeout}
			if tc.wildcard {
				cfg.DefaultMode, cfg.ForwardFile = "direct", "str://*.rule.test proxy"
			}
			if tc.want == "stopped" {
				cfg.Timeout = time.Minute // Neither the handshake nor the collector can expire during the Stop observation.
			}
			var origins [2]*net.TCPListener
			var direct [2]*net.UDPConn
			routes := make(map[string]string)
			for i := range origins {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { ln.Close() })
				if err := ln.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { pc.Close() })
				origins[i], direct[i] = ln, pc
				target := pc.LocalAddr().String()
				cfg.QueryServers = append(cfg.QueryServers, target)
				routes[target] = ln.Addr().String()
			}
			var unansweredCONNECT string
			if tc.second == "CONNECT timeout" {
				unansweredCONNECT = cfg.QueryServers[1]
			}
			cfg.ParentAddrs = []string{dnsHalfCloseHTTPParent(t, routes, unansweredCONNECT, deadline)}
			svc, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			stopStarted := false
			t.Cleanup(func() {
				if !stopStarted {
					svc.Stop()
				}
			})
			if tc.name == "default/no-destination" {
				// The listener is IPv4 and bound to a concrete address. That address
				// alone must not stand in for a destination received with the query.
				if err := ipv4.NewPacketConn(svc.listeners[0]).SetControlMessage(ipv4.FlagDst, false); err != nil {
					t.Fatal(err)
				}
			}
			client, err := net.DialUDP("udp4", nil, svc.listeners[0].LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { client.Close() })
			if err := client.SetWriteDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			query := testDNSQuery("host.rule.test", mdns.TypeA)
			var request mdns.Msg
			if err := request.Unpack(query); err != nil {
				t.Fatal(err)
			}
			empty := new(mdns.Msg).SetReply(&request)
			answer := empty.Copy()
			answer.Answer = []mdns.RR{&mdns.A{
				Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 47},
				A:   net.IPv4(192, 0, 2, 47),
			}}
			sent := time.Now()
			if _, err := client.Write(query); err != nil {
				t.Fatal(err)
			}
			var peers [2]*net.TCPConn
			for i, ln := range origins {
				c, err := ln.AcceptTCP()
				if err != nil {
					t.Fatalf("resolver %d: %v", i, err)
				}
				t.Cleanup(func() { c.Close() })
				if err := c.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				peers[i] = c
				if cfg.QueryServers[i] == unansweredCONNECT {
					// The parent has received CONNECT, but the service is still waiting for its 200.
					continue
				}
				frame, err := (&mdns.Conn{Conn: c}).ReadMsgHeader(nil)
				if err != nil || !bytes.Equal(frame, query) {
					t.Fatalf("resolver %d received %x, want %x: %v", i, frame, query, err)
				}
			}
			ready := time.Now()
			window := cfg.Timeout + time.Second
			earliestCutoff := sent.Add(window) // The collector starts after the UDP query is sent.
			var heldFIN chan error
			if tc.second == "hold" {
				// Observe FIN independently of UDP. Reading TCP only after the datagram could
				// mistake a FIN already queued at the handshake timeout for cancellation at the cutoff.
				heldFIN = make(chan error, 1)
				go func() {
					if !time.Now().Before(sent.Add(timeout)) {
						heldFIN <- errors.New("fixture started watching the held stream after the handshake timeout")
						return
					}
					err := proxyDNSStreamRead(peers[1], deadline.Add(-time.Second), io.EOF)
					if elapsed := time.Since(sent); err == nil && elapsed < window {
						err = fmt.Errorf("held resolver saw FIN after %v, before the %v collection window", elapsed, window)
					}
					heldFIN <- err
				}()
			}
			if tc.first == "empty" && tc.second == "empty" && !tc.wildcard {
				// Delay both replies so starting a new window at the first empty reply is observable.
				checkProxyDNSDatagram(t, client, ready.Add(time.Second), "silence", answer)
			}
			for i, action := range []string{tc.first, tc.second} {
				peer := peers[i]
				switch action {
				case "empty":
					err = (&mdns.Conn{Conn: peer}).WriteMsg(empty)
				case "EOF":
					err = peer.CloseWrite()
				case "CONNECT timeout":
					// No DNS bytes or resolver FIN: the service must abandon this handshake before collection ends.
					checkProxyDNSStreamRead(t, peer, earliestCutoff, io.EOF)
					if elapsed := time.Since(sent); elapsed < timeout {
						t.Fatalf("unanswered CONNECT closed after %v, before the %v handshake timeout", elapsed, timeout)
					}
					continue
				case "late answer":
					// CONNECT had already completed when the resolver received the query. Waiting
					// one full timeout from that event puts this write past the old socket deadline.
					checkProxyDNSStreamRead(t, peer, ready.Add(timeout), os.ErrDeadlineExceeded)
					if !time.Now().Before(earliestCutoff) {
						t.Fatal("fixture missed the collection window before releasing the answer")
					}
					if err := peer.SetWriteDeadline(earliestCutoff); err != nil {
						t.Fatal(err)
					}
					fallthrough
				case "answer":
					err = (&mdns.Conn{Conn: peer}).WriteMsg(answer)
				case "partial answer":
					wire, packErr := answer.Pack()
					if packErr != nil {
						t.Fatal(packErr)
					}
					size := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
					err = utils.WriteFull(peer, append(size, wire[:len(wire)-1]...))
				case "hold":
					continue
				}
				if err != nil {
					t.Fatalf("resolver %d %s: %v", i, action, err)
				}
				if i == 0 {
					// The parent relays FIN independently in both directions. Wait for the
					// service to finish this exchange before releasing the other resolver.
					checkProxyDNSStreamRead(t, peer, deadline, io.EOF)
				}
			}
			if tc.want == "stopped" {
				// Both requests reached their resolvers and both streams are still open. One lacks
				// its reply length, the other lacks only the last byte of the advertised body.
				for _, peer := range peers {
					checkProxyDNSStreamRead(t, peer, time.Now().Add(100*time.Millisecond), os.ErrDeadlineExceeded)
				}
				stopBy := time.Now().Add(3 * time.Second)
				if !stopBy.Before(deadline) {
					t.Fatal("fixture socket deadlines would interfere with the Stop observation")
				}
				stopped := make(chan struct{})
				stopStarted = true
				go func() {
					svc.Stop()
					close(stopped)
				}()
				for _, peer := range peers {
					checkProxyDNSStreamRead(t, peer, stopBy, io.EOF)
				}
				select {
				case <-stopped:
				case <-time.After(time.Until(stopBy)):
					t.Fatal("Stop did not return after both upstream streams closed")
				}
				return
			}
			until := ready.Add(window + 600*time.Millisecond)
			if tc.second == "answer" {
				until = sent.Add(timeout) // An early winner must reach the client before collection ends.
			}
			wantEmpty := tc.want == "zero bytes" || tc.want == "single NUL"
			if wantEmpty && !time.Now().Before(earliestCutoff) {
				t.Fatal("fixture started observing UDP too late to detect a premature cutoff")
			}
			received := checkProxyDNSDatagram(t, client, until, tc.want, answer)
			if wantEmpty && received.Before(earliestCutoff) {
				t.Fatalf("received %s after %v, before the %v collection window", tc.want, received.Sub(sent), window)
			}
			if heldFIN != nil {
				// See the service cancel the read before letting the resolver send its own FIN.
				if err := <-heldFIN; err != nil {
					t.Fatal(err)
				}
				if err := peers[1].CloseWrite(); err != nil {
					t.Fatal(err)
				}
				checkProxyDNSDatagram(t, client, time.Now().Add(200*time.Millisecond), "silence", answer)
			}
			if tc.wildcard {
				for _, pc := range direct {
					// A fallback query would already be queued, even if it never got a reply.
					checkProxyDNSDatagram(t, pc, time.Now().Add(100*time.Millisecond), "silence", answer)
				}
			}
		})
	}
}

// The general CONNECT fixture closes both sockets on the first FIN. This parent
// preserves a half-close so the resolver can observe the service's reverse FIN.
func dnsHalfCloseHTTPParent(t *testing.T, routes map[string]string, unansweredCONNECT string, deadline time.Time) string {
	t.Helper()
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, ok := routes[r.Host]
		if r.Method != http.MethodConnect || !ok {
			http.Error(w, "unexpected CONNECT target", http.StatusBadRequest)
			return
		}
		origin, err := (&net.Dialer{Deadline: deadline}).DialContext(r.Context(), "tcp4", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer origin.Close()
		client, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if client.SetDeadline(deadline) != nil || origin.SetDeadline(deadline) != nil {
			return
		}
		if r.Host != unansweredCONNECT {
			if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
		}
		utils.CopyConn(&utils.ReaderConn{Conn: client, Reader: rw.Reader}, origin)
	}))
	t.Cleanup(parent.Close)
	return parent.Listener.Addr().String()
}

func checkProxyDNSStreamRead(t *testing.T, c *net.TCPConn, until time.Time, want error) {
	t.Helper()
	if err := proxyDNSStreamRead(c, until, want); err != nil {
		t.Fatal(err)
	}
}

func proxyDNSStreamRead(c *net.TCPConn, until time.Time, want error) error {
	if !time.Now().Before(until) {
		return fmt.Errorf("TCP observation on %s started after its deadline", c.LocalAddr())
	}
	if err := c.SetReadDeadline(until); err != nil {
		return err
	}
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, want) {
		return fmt.Errorf("TCP on %s read %x, %v; want no bytes and %v", c.LocalAddr(), b[:n], err, want)
	}
	return nil
}

func checkProxyDNSDatagram(t *testing.T, c *net.UDPConn, until time.Time, want string, answer *mdns.Msg) time.Time {
	t.Helper()
	if !time.Now().Before(until) {
		t.Fatalf("UDP observation on %s started after its deadline", c.LocalAddr())
	}
	if err := c.SetReadDeadline(until); err != nil {
		t.Fatal(err)
	}
	var buf [4096]byte
	n, err := c.Read(buf[:])
	received := time.Now()
	var got string
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		got = "silence"
	case err != nil:
		t.Fatalf("UDP read on %s: %v", c.LocalAddr(), err)
	case n == 0:
		got = "zero bytes"
	case n == 1 && buf[0] == 0:
		got = "single NUL"
	default:
		var m mdns.Msg
		if err := m.Unpack(buf[:n]); err != nil {
			t.Fatalf("received malformed %d-byte datagram %x; want %s: %v", n, buf[:n], want, err)
		}
		if !m.Response || m.Id != answer.Id || len(m.Question) != 1 || m.Question[0] != answer.Question[0] ||
			m.Rcode != mdns.RcodeSuccess || len(m.Answer) != 1 || !mdns.IsDuplicate(m.Answer[0], answer.Answer[0]) {
			t.Fatalf("UDP on %s received %v; want %s", c.LocalAddr(), &m, want)
		}
		got = "answer"
	}
	if got != want {
		t.Fatalf("UDP on %s received %s; want %s", c.LocalAddr(), got, want)
	}
	return received
}
