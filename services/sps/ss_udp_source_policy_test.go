package sps

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/ss"
)

func TestSSUDPClientIPPolicy(t *testing.T) {
	const (
		source     = "str://127.0.0.1/32"
		wireTarget = "policy-target.test:53"
		request    = "request from client"
		response   = "reply from UDP target"
		quiet      = 500 * time.Millisecond
	)
	for _, tc := range []struct {
		name, allow, deny string
		useParent, admit  bool
	}{
		{name: "denylisted_direct", deny: source},
		{name: "outside_allowlist_with_parent", allow: "str://192.0.2.1", useParent: true},
		{name: "outside_denylist_direct", deny: "str://192.0.2.1", admit: true},
		{name: "allowlist_overrides_denylist", allow: source, deny: source, useParent: true, admit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { target.Close() })
			targetAddr := target.LocalAddr().String()

			var callbacks atomic.Int32
			authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				callbacks.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(authServer.Close)
			cfg := Config{
				IPAllowFile: tc.allow,
				IPDenyFile:  tc.deny,
				AuthURL:     authServer.URL,
				AuthNoUser:  true,
				RewriteFile: "str://" + wireTarget + "=" + targetAddr,
				ParentProto: "socks",
				LBRetryTime: time.Hour, // Keep background health checks out of the connection observation.
			}
			var parent *net.TCPListener
			if tc.useParent {
				if tc.admit {
					cfg.ParentAddrs = []string{startSocks5UDPParent(t)}
				} else {
					parent, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { parent.Close() })
					cfg.ParentAddrs = []string{parent.Addr().String()}
				}
			}
			client, relay := startSSUDPPolicyClient(t, cfg)
			packet, err := ss.PacketWithAddr(wireTarget, []byte(request))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.WriteTo(packet, relay); err != nil {
				t.Fatal(err)
			}

			var buf [512]byte
			if !tc.admit {
				if parent != nil {
					if err := parent.SetDeadline(time.Now().Add(quiet)); err != nil {
						t.Fatal(err)
					}
					conn, err := parent.Accept()
					if conn != nil {
						conn.Close()
					}
					if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Errorf("denied source: SOCKS parent Accept = %v, want timeout", err)
					}
				}
				if err := target.SetReadDeadline(time.Now().Add(quiet)); err != nil {
					t.Fatal(err)
				}
				if n, _, err := target.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("denied source: target received %q, err = %v, want timeout", buf[:n], err)
				}
				if err := client.SetReadDeadline(time.Now().Add(quiet)); err != nil {
					t.Fatal(err)
				}
				if n, _, err := client.ReadFrom(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("denied source: client received %d bytes, err = %v, want timeout", n, err)
				}
				if got := callbacks.Load(); got != 0 {
					t.Errorf("denied source triggered %d authentication callbacks", got)
				}
				return
			}

			if err := target.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			n, peer, err := target.ReadFrom(buf[:])
			if err != nil || string(buf[:n]) != request {
				t.Fatalf("target received %q, err = %v", buf[:n], err)
			}
			if _, err := target.WriteTo([]byte(response), peer); err != nil {
				t.Fatal(err)
			}
			if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			n, from, err := client.ReadFrom(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			addr, payload, err := ss.SplitPacket(buf[:n])
			if err != nil || from.String() != relay.String() || addr != targetAddr || string(payload) != response {
				t.Fatalf("client reply from %v: target %q, payload %q, err = %v", from, addr, payload, err)
			}
			if got := callbacks.Load(); got != 1 {
				t.Errorf("allowed source triggered %d authentication callbacks, want 1", got)
			}
		})
	}
}

func TestSSUDPWildcardPreservesEachIngress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses the Linux loopback /8")
	}
	authCalls, reports := make(chan url.Values, 4), make(chan url.Values, 4)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth" {
			authCalls <- r.URL.Query()
		} else {
			reports <- r.URL.Query()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(api.Close)
	origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { origin.Close() })
	client, relay := startSSUDPPolicyClient(t, Config{
		LocalAddrs: []string{":0"}, BindListen: true, IPAllowFile: "str://127.0.0.1",
		AuthNoUser: true, AuthURL: api.URL + "/auth", TrafficURL: api.URL + "/traffic",
	})
	deadline := time.Now().Add(5 * time.Second)
	if err := origin.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	target := origin.LocalAddr().String()
	entries := make(map[string]string)
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		entry := &net.UDPAddr{IP: net.ParseIP(ip), Port: relay.Port}
		entries[ip] = entry.String()
		request, err := ss.PacketWithAddr(target, []byte(ip))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.WriteTo(request, entry); err != nil {
			t.Fatal(err)
		}
	}
	var buf [512]byte
	peers := make(map[string]net.Addr)
	for range entries {
		n, peer, err := origin.ReadFrom(buf[:])
		payload := string(buf[:n])
		if err != nil || entries[payload] == "" || peers[payload] != nil || peer.(*net.UDPAddr).IP.String() != payload {
			t.Fatalf("origin got %q from %v, err %v", payload, peer, err)
		}
		peers[payload] = peer
	}
	// Both requests have the same client and target and are still in flight.
	for ip, peer := range peers {
		if _, err := origin.WriteTo([]byte("reply-"+ip), peer); err != nil {
			t.Fatal(err)
		}
		n, from, err := client.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		addr, reply, err := ss.SplitPacket(buf[:n])
		if err != nil || from.String() != entries[ip] || addr != target || string(reply) != "reply-"+ip {
			t.Fatalf("reply from %v, target %q, payload %q, err %v", from, addr, reply, err)
		}
	}
	for _, observation := range []struct {
		calls chan url.Values
		field string
	}{{authCalls, "local_addr"}, {reports, "server_addr"}} {
		seen := make(map[string]bool)
		for range entries {
			select {
			case q := <-observation.calls:
				entry := q.Get(observation.field)
				ip, _, err := net.SplitHostPort(entry)
				if err != nil || entries[ip] != entry || seen[entry] || q.Get("client_addr") != client.LocalAddr().String() {
					t.Fatalf("unexpected %s callback: %v", observation.field, q)
				}
				seen[entry] = true
				if observation.field == "server_addr" && (q.Get("bytes") != strconv.Itoa(len(ip)+len("reply-"+ip)) ||
					q.Get("out_local_addr") != peers[ip].String() || q.Get("out_remote_addr") != target) {
					t.Fatalf("wrong traffic accounting for %s: %v", entry, q)
				}
			case <-time.After(time.Until(deadline)):
				t.Fatalf("missing %s callbacks", observation.field)
			}
		}
	}
}

func startSSUDPPolicyClient(t *testing.T, cfg Config) (net.PacketConn, *net.UDPAddr) {
	t.Helper()
	if len(cfg.LocalAddrs) == 0 {
		cfg.LocalAddrs = []string{freeTCPAddr(t)}
	}
	cfg.LocalType = "tcp"
	cfg.SSMethod, cfg.SSKey = "aes-256-cfb", "test-source-policy"
	cfg.SSUDPEnabled = true
	cfg.Timeout = 3 * time.Second
	service, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Stop)
	if err := service.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: service.lners[0].Addr().(*net.TCPAddr).Port}
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	spec, err := ss.NewCipherSpec(cfg.SSMethod, cfg.SSKey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ss.WrapPacketConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	return client, relay
}
