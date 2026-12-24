package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/pion/stun/v4"
	"goproxy/socksudp"
)

func TestNormalizeToolsAction(t *testing.T) {
	cases := map[string]string{
		"nattype":    "nattype",
		"nat":        "nattype",
		"nat-type":   "nattype",
		"port":       "port",
		"check-port": "port",
		"ip":         "ip",
		"out-ip":     "ip",
		"s5udp":      "s5udp",
		"s5-udp":     "s5udp",
		"  S5UDP  ":  "s5udp",
		"  NAT  ":    "nattype",
	}
	for in, want := range cases {
		if got := normalizeToolsAction(in); got != want {
			t.Fatalf("normalizeToolsAction(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseS5Addr(t *testing.T) {
	valid := []struct {
		in       string
		hostPort string
		user     string
		pass     string
	}{
		{in: "127.0.0.1:1080", hostPort: "127.0.0.1:1080"},
		{in: "[::1]:1080", hostPort: "[::1]:1080"},
		{in: "user:pass@127.0.0.1:1080", hostPort: "127.0.0.1:1080", user: "user", pass: "pass"},
		{in: "user:p@ss@127.0.0.1:1080", hostPort: "127.0.0.1:1080", user: "user", pass: "p@ss"},
		{in: "user@127.0.0.1:1080", hostPort: "127.0.0.1:1080", user: "user"},
		{in: "socks5://127.0.0.1:1080", hostPort: "127.0.0.1:1080"},
		{in: "socks5://alice:secret@127.0.0.1:1080", hostPort: "127.0.0.1:1080", user: "alice", pass: "secret"},
		{in: "socks5://alice:secret@[::1]:1080", hostPort: "[::1]:1080", user: "alice", pass: "secret"},
	}
	for _, tc := range valid {
		hp, u, p, err := parseS5Addr(tc.in)
		if err != nil {
			t.Fatalf("parseS5Addr(%q) error: %v", tc.in, err)
		}
		if hp != tc.hostPort || u != tc.user || p != tc.pass {
			t.Fatalf("parseS5Addr(%q) = (%q, %q, %q), want (%q, %q, %q)", tc.in, hp, u, p, tc.hostPort, tc.user, tc.pass)
		}
	}

	invalid := []string{
		"",
		"   ",
		"127.0.0.1",
		":1080",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"http://127.0.0.1:1080",
		"socks5://",
		"socks5://127.0.0.1:1080/path",
	}
	for _, in := range invalid {
		if _, _, _, err := parseS5Addr(in); err == nil {
			t.Fatalf("parseS5Addr(%q) succeeded unexpectedly", in)
		}
	}
}

func TestNormalizeS5DNS(t *testing.T) {
	cases := map[string]string{
		"8.8.8.8":      "8.8.8.8:53",
		"8.8.8.8:53":   "8.8.8.8:53",
		"8.8.8.8:5353": "8.8.8.8:5353",
		"::1":          "[::1]:53",
		"[::1]":        "[::1]:53",
		"[::1]:5353":   "[::1]:5353",
	}
	for in, want := range cases {
		got, err := normalizeS5DNS(in)
		if err != nil {
			t.Fatalf("normalizeS5DNS(%q) error: %v", in, err)
		}
		if got != want {
			t.Fatalf("normalizeS5DNS(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "   ", ":53", "8.8.8.8:0", "8.8.8.8:70000"} {
		if _, err := normalizeS5DNS(bad); err == nil {
			t.Fatalf("normalizeS5DNS(%q) accepted invalid input", bad)
		}
	}
}

func startMockSOCKS5DNSRelay(t *testing.T, wantUser, wantPass string, rcode int, answerIP string) string {
	t.Helper()
	udpRelay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpRelay.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = tcpLn.Close()
		_ = udpRelay.Close()
	})

	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if wantUser != "" {
					if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
						return
					}
					var ahdr [2]byte
					if _, err := io.ReadFull(c, ahdr[:]); err != nil || ahdr[0] != 0x01 {
						return
					}
					u := make([]byte, int(ahdr[1]))
					if _, err := io.ReadFull(c, u); err != nil {
						return
					}
					var plen [1]byte
					if _, err := io.ReadFull(c, plen[:]); err != nil {
						return
					}
					p := make([]byte, int(plen[0]))
					if _, err := io.ReadFull(c, p); err != nil {
						return
					}
					if string(u) != wantUser || string(p) != wantPass {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
						return
					}
				} else {
					if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
						return
					}
				}
				var reqHdr [4]byte
				if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x03 {
					return
				}
				switch reqHdr[3] {
				case 0x01:
					var addr [6]byte
					if _, err := io.ReadFull(c, addr[:]); err != nil {
						return
					}
				case 0x04:
					var addr [18]byte
					if _, err := io.ReadFull(c, addr[:]); err != nil {
						return
					}
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					addr := make([]byte, int(l[0])+2)
					if _, err := io.ReadFull(c, addr); err != nil {
						return
					}
				default:
					return
				}
				port := udpRelay.LocalAddr().(*net.UDPAddr).Port
				reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], uint16(port))
				if _, err := c.Write(reply); err != nil {
					return
				}
				var buf [16]byte
				for {
					if _, err := c.Read(buf[:]); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, clientAddr, err := udpRelay.ReadFrom(buf)
			if err != nil {
				return
			}
			target, payload, err := socksudp.SplitDatagram(buf[:n])
			if err != nil {
				continue
			}
			var q dns.Msg
			if err := q.Unpack(payload); err != nil {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(&q)
			resp.Rcode = rcode
			if rcode == dns.RcodeSuccess && answerIP != "" && len(q.Question) > 0 {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					A: net.ParseIP(answerIP).To4(),
				})
			}
			packed, err := resp.Pack()
			if err != nil {
				continue
			}
			header, err := socksudp.BuildHeader(target)
			if err != nil {
				continue
			}
			_, _ = udpRelay.WriteTo(append(header, packed...), clientAddr)
		}
	}()

	return tcpLn.Addr().String()
}

func TestRunToolsS5UDP(t *testing.T) {
	t.Run("NoAuthSuccess", func(t *testing.T) {
		addr := startMockSOCKS5DNSRelay(t, "", "", dns.RcodeSuccess, "192.0.2.42")
		var out bytes.Buffer
		if err := runToolsS5UDPTo(context.Background(), &out, addr, "8.8.8.8", "example.com", 2*time.Second); err != nil {
			t.Fatalf("runToolsS5UDPTo: %v", err)
		}
		if !strings.Contains(out.String(), "example.com.") || !strings.Contains(out.String(), "192.0.2.42") {
			t.Fatalf("unexpected output: %q", out.String())
		}
	})

	t.Run("AuthSuccessAndFailure", func(t *testing.T) {
		addr := startMockSOCKS5DNSRelay(t, "alice", "secret", dns.RcodeSuccess, "198.51.100.7")
		var out bytes.Buffer
		if err := runToolsS5UDPTo(context.Background(), &out, "socks5://alice:secret@"+addr, "1.1.1.1:53", "auth.example", 2*time.Second); err != nil {
			t.Fatalf("runToolsS5UDPTo auth: %v", err)
		}
		if !strings.Contains(out.String(), "198.51.100.7") {
			t.Fatalf("unexpected output: %q", out.String())
		}
		if err := runToolsS5UDPTo(context.Background(), &out, "alice:wrong@"+addr, "1.1.1.1:53", "auth.example", 2*time.Second); err == nil {
			t.Fatal("expected auth failure error")
		}
	})

	t.Run("NXDOMAINError", func(t *testing.T) {
		addr := startMockSOCKS5DNSRelay(t, "", "", dns.RcodeNameError, "")
		var out bytes.Buffer
		if err := runToolsS5UDPTo(context.Background(), &out, addr, "8.8.8.8:53", "missing.invalid", 2*time.Second); err == nil {
			t.Fatal("expected DNS NXDOMAIN failure")
		}
	})

	t.Run("ValidationErrors", func(t *testing.T) {
		var out bytes.Buffer
		if err := runToolsS5UDPTo(context.Background(), &out, "", "8.8.8.8:53", "example.com", time.Second); err == nil {
			t.Fatal("expected error for empty --s5addr")
		}
		if err := runToolsS5UDPTo(context.Background(), &out, "127.0.0.1:1080", "8.8.8.8:53", "", time.Second); err == nil {
			t.Fatal("expected error for empty --s5domain")
		}
	})
}

func TestNormalizeRootArgs(t *testing.T) {
	tests := []struct {
		name        string
		in          []string
		want        []string
		showVersion bool
	}{
		{
			name:        "root version",
			in:          []string{"--version"},
			showVersion: true,
		},
		{
			name:        "subcommand version",
			in:          []string{"http", "--version"},
			showVersion: true,
		},
		{
			name:        "global flags then subcommand version",
			in:          []string{"--nolog", "http", "-p", ":8080", "--version"},
			showVersion: true,
		},
		{
			name: "update version flag preserved",
			in:   []string{"update", "--version", "v15.2"},
			want: []string{"update", "--version", "v15.2"},
		},
		{
			name: "leading debug before update version",
			in:   []string{"--debug", "update", "--version", "v15.2"},
			want: []string{"update", "--debug", "--version", "v15.2"},
		},
		{
			name: "double dash stops version scan",
			in:   []string{"http", "--", "--version"},
			want: []string{"http", "--", "--version"},
		},
		{
			name: "relocate leading global bool flags",
			in:   []string{"--debug", "--nolog", "http", "-p", ":8080"},
			want: []string{"http", "--debug", "--nolog", "-p", ":8080"},
		},
		{
			name: "relocate leading value flags both forms",
			in:   []string{"--trace", "--pprof", "--log", "a.log", "--debugger=6060", "--debug-dir", "/var/prof", "socks", "-p", ":1080"},
			want: []string{"socks", "--trace", "--pprof", "--log", "a.log", "--debugger=6060", "--debug-dir", "/var/prof", "-p", ":1080"},
		},
		{
			name: "unknown subcommand not relocated",
			in:   []string{"--debug", "unknowncmd", "-p", ":80"},
			want: []string{"--debug", "unknowncmd", "-p", ":80"},
		},
		{
			name: "subcommand first unchanged",
			in:   []string{"http", "-p", ":8080"},
			want: []string{"http", "-p", ":8080"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, show := normalizeRootArgs(tc.in)
			if show != tc.showVersion {
				t.Fatalf("normalizeRootArgs(%#v) showVersion = %v, want %v", tc.in, show, tc.showVersion)
			}
			if !tc.showVersion && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizeRootArgs(%#v) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
}

func TestRunToolsPortValidatesArguments(t *testing.T) {
	for _, tc := range []struct {
		host    string
		port    int
		timeout time.Duration
	}{
		{host: "", port: 80, timeout: time.Second},
		{host: "127.0.0.1", port: 0, timeout: time.Second},
		{host: "127.0.0.1", port: 65536, timeout: time.Second},
		{host: "127.0.0.1", port: 80, timeout: 0},
	} {
		if err := runToolsPort(tc.host, tc.port, tc.timeout); err == nil {
			t.Fatalf("runToolsPort(%q, %d, %v) accepted invalid input", tc.host, tc.port, tc.timeout)
		}
	}
}

func TestNewSTUNConnBindsSelectedRouteIP(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	conn, err := newSTUNConn(server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.close()
	local := conn.conn.LocalAddr().(*net.UDPAddr)
	if local.IP.IsUnspecified() || !local.IP.IsLoopback() {
		t.Fatalf("STUN socket bound to %s, want selected loopback route", local)
	}
}

func TestDetectNATTypeRecognizesNoNAT(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		n, clientAddr, err := server.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		request := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
		if err := request.Decode(); err != nil {
			done <- err
			return
		}
		response, err := stun.Build(
			stun.NewTransactionIDSetter(request.TransactionID),
			stun.BindingSuccess,
			&stun.XORMappedAddress{IP: clientAddr.IP, Port: clientAddr.Port},
		)
		if err != nil {
			done <- err
			return
		}
		_, err = server.WriteToUDP(response.Raw, clientAddr)
		done <- err
	}()

	result, err := detectNATType(server.LocalAddr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if result.mapping != "endpoint independent (no NAT)" {
		t.Fatalf("mapping = %q", result.mapping)
	}
	if result.external == "" {
		t.Fatal("missing external address")
	}
}
