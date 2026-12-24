package tun

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"goproxy/services/socks5/wire"
	"goproxy/socksudp"

	S "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/shadowsocks/go-shadowsocks2/socks"
)

func TestParseAddresses(t *testing.T) {
	v4, v6, err := parseAddresses("198.18.0.1/30", "fdfe:dcba:9876::1/126")
	if err != nil {
		t.Fatal(err)
	}
	if len(v4) != 1 || v4[0].String() != "198.18.0.1/30" {
		t.Fatalf("IPv4 prefixes = %v", v4)
	}
	if len(v6) != 1 || v6[0].String() != "fdfe:dcba:9876::1/126" {
		t.Fatalf("IPv6 prefixes = %v", v6)
	}
}

func TestOptionsForConfigPreservesDeviceSettings(t *testing.T) {
	cfg := Config{
		Name: "tun-test", Inet4Address: "198.18.0.1/30",
		Inet6Address: "fdfe:dcba:9876::1/126", MTU: 1400, AutoRoute: true,
	}
	opts, err := optionsForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Name != cfg.Name || opts.MTU != cfg.MTU || !opts.AutoRoute || !opts.StrictRoute {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if len(opts.Inet4Address) != 1 || len(opts.Inet6Address) != 1 {
		t.Fatalf("addresses missing from options: %+v", opts)
	}
}

func TestParseAddressesRejectsInvalidPrefix(t *testing.T) {
	if _, _, err := parseAddresses("not-a-prefix", ""); err == nil {
		t.Fatal("expected invalid IPv4 prefix error")
	}
	if _, _, err := parseAddresses("", "not-a-prefix"); err == nil {
		t.Fatal("expected invalid IPv6 prefix error")
	}
}

func TestParseSocks5Proxy(t *testing.T) {
	valid := []struct {
		raw      string
		wantAddr string
		wantUser string
		wantPass string
	}{
		{"", "", "", ""},
		{"127.0.0.1:1080", "127.0.0.1:1080", "", ""},
		{"[::1]:1080", "[::1]:1080", "", ""},
		{"alice:secret@127.0.0.1:1080", "127.0.0.1:1080", "alice", "secret"},
		{"alice:secret@[::1]:1080", "[::1]:1080", "alice", "secret"},
		{"socks5://127.0.0.1:1080", "127.0.0.1:1080", "", ""},
		{"socks5://alice:secret@127.0.0.1:1080", "127.0.0.1:1080", "alice", "secret"},
		{"socks://alice:p%40ss@[::1]:1080", "[::1]:1080", "alice", "p@ss"},
	}
	for _, tc := range valid {
		addr, user, pass, err := parseSocks5Proxy(tc.raw)
		if err != nil {
			t.Fatalf("parseSocks5Proxy(%q) unexpected error: %v", tc.raw, err)
		}
		if addr != tc.wantAddr || user != tc.wantUser || pass != tc.wantPass {
			t.Fatalf("parseSocks5Proxy(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, addr, user, pass, tc.wantAddr, tc.wantUser, tc.wantPass)
		}
	}

	svc, err := New(Config{
		Inet4Address: "198.18.0.1/30",
		Socks5Proxy:  "socks5://alice:secret@127.0.0.1:1080",
	})
	if err != nil {
		t.Fatalf("New with authenticated socks5 proxy: %v", err)
	}
	if svc.proxyAddr != "127.0.0.1:1080" || svc.proxyUser != "alice" || svc.proxyPass != "secret" {
		t.Fatalf("Service parsed proxy = (%q, %q, %q)", svc.proxyAddr, svc.proxyUser, svc.proxyPass)
	}

	invalid := []string{
		"http://127.0.0.1:1080",
		"socks4://127.0.0.1:1080",
		"127.0.0.1",
		":1080",
		"127.0.0.1:0",
		"socks5://127.0.0.1",
		"socks5://:1080",
		"socks5://127.0.0.1:0",
		"alice@127.0.0.1:1080",
		":secret@127.0.0.1:1080",
		"alice:@127.0.0.1:1080",
		"socks5://alice:secret@127.0.0.1:1080/extra",
		"socks5://alice:secret@127.0.0.1:1080?k=v",
	}
	for _, raw := range invalid {
		if _, _, _, err := parseSocks5Proxy(raw); err == nil {
			t.Fatalf("parseSocks5Proxy(%q) succeeded, want error", raw)
		}
		if _, err := New(Config{Inet4Address: "198.18.0.1/30", Socks5Proxy: raw}); err == nil {
			t.Fatalf("New accepted invalid Socks5Proxy %q", raw)
		}
	}
}

func TestTunHandlerAuthenticatedSocks5TCPAndUDP(t *testing.T) {
	const (
		wantUser = "tunuser"
		wantPass = "tunpass"
	)
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = tcpLn.Close()
		t.Fatal(err)
	}
	udpAssociated := make(chan struct{}, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			target, payload, err := socksudp.SplitDatagram(buf[:n])
			if err != nil {
				continue
			}
			header, err := socksudp.BuildHeader(target)
			if err != nil {
				continue
			}
			reply := append(header, append([]byte("udp-ok:"), payload...)...)
			_, _ = udpPC.WriteTo(reply, addr)
		}
	})
	wg.Go(func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 5 || hdr[1] == 0 {
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				offeredAuth := false
				for _, m := range methods {
					if m == 2 {
						offeredAuth = true
						break
					}
				}
				if !offeredAuth {
					_, _ = conn.Write([]byte{5, 0xff})
					return
				}
				if _, err := conn.Write([]byte{5, 2}); err != nil {
					return
				}
				var authHdr [2]byte
				if _, err := io.ReadFull(conn, authHdr[:]); err != nil || authHdr[0] != 1 {
					return
				}
				uBuf := make([]byte, int(authHdr[1]))
				if _, err := io.ReadFull(conn, uBuf); err != nil {
					return
				}
				var pLen [1]byte
				if _, err := io.ReadFull(conn, pLen[:]); err != nil {
					return
				}
				pBuf := make([]byte, int(pLen[0]))
				if _, err := io.ReadFull(conn, pBuf); err != nil {
					return
				}
				if string(uBuf) != wantUser || string(pBuf) != wantPass {
					_, _ = conn.Write([]byte{1, 1})
					return
				}
				if _, err := conn.Write([]byte{1, 0}); err != nil {
					return
				}
				var reqHdr [3]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 5 || reqHdr[2] != 0 {
					return
				}
				if _, err := socks.ReadAddr(conn); err != nil {
					return
				}
				switch reqHdr[1] {
				case 1: // CONNECT
					if err := wire.WriteReply(conn, 0, conn.LocalAddr()); err != nil {
						return
					}
					buf := make([]byte, 1024)
					n, err := conn.Read(buf)
					if err == nil && n > 0 {
						_, _ = conn.Write(append([]byte("tcp-ok:"), buf[:n]...))
					}
				case 3: // UDP ASSOCIATE
					if err := wire.WriteReply(conn, 0, udpPC.LocalAddr()); err != nil {
						return
					}
					select {
					case udpAssociated <- struct{}{}:
					default:
					}
					var drain [1]byte
					_, _ = conn.Read(drain[:])
				}
			})
		}
	})
	t.Cleanup(func() {
		_ = tcpLn.Close()
		_ = udpPC.Close()
		wg.Wait()
	})

	proxyAddr := tcpLn.Addr().String()
	goodHandler := &tunHandler{
		cfg:       Config{Inet4Address: "198.18.0.1/30"},
		proxyAddr: proxyAddr,
		proxyUser: wantUser,
		proxyPass: wantPass,
		dialer:    &net.Dialer{Timeout: 2 * time.Second},
	}
	badHandler := &tunHandler{
		cfg:       Config{Inet4Address: "198.18.0.1/30"},
		proxyAddr: proxyAddr,
		proxyUser: wantUser,
		proxyPass: "wrong-pass",
		dialer:    &net.Dialer{Timeout: 2 * time.Second},
	}

	// Authenticated TCP CONNECT succeeds.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := goodHandler.dialTCP(ctx, M.ParseSocksaddr("198.51.100.10:443"))
	if err != nil {
		t.Fatalf("dialTCP with valid auth: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		_ = conn.Close()
		t.Fatalf("dialTCP write: %v", err)
	}
	replyBuf := make([]byte, 64)
	n, err := conn.Read(replyBuf)
	_ = conn.Close()
	if err != nil || string(replyBuf[:n]) != "tcp-ok:hello" {
		t.Fatalf("dialTCP reply = (%q, %v), want tcp-ok:hello", replyBuf[:n], err)
	}

	// Wrong credentials rejected on TCP CONNECT.
	if badConn, err := badHandler.dialTCP(ctx, M.ParseSocksaddr("198.51.100.10:443")); err == nil {
		_ = badConn.Close()
		t.Fatal("dialTCP unexpectedly succeeded with wrong password")
	}

	// Authenticated UDP ASSOCIATE via NewPacketConnectionEx succeeds.
	tunSidePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tunSidePC.Close()
	peerPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peerPC.Close()

	udpCtx, udpCancel := context.WithCancel(t.Context())
	defer udpCancel()
	udpClosed := make(chan error, 1)
	go goodHandler.NewPacketConnectionEx(udpCtx, S.NewPacketConn(tunSidePC), M.ParseSocksaddr(peerPC.LocalAddr().String()), M.Socksaddr{}, func(err error) {
		udpClosed <- err
	})

	select {
	case <-udpAssociated:
	case err := <-udpClosed:
		t.Fatalf("NewPacketConnectionEx exited before UDP association: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for authenticated SOCKS5 UDP association")
	}

	if _, err := peerPC.WriteTo([]byte("ping-udp"), tunSidePC.LocalAddr()); err != nil {
		t.Fatalf("peerPC write: %v", err)
	}
	_ = peerPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	udpResp := make([]byte, 128)
	rn, _, err := peerPC.ReadFrom(udpResp)
	if err != nil || string(udpResp[:rn]) != "udp-ok:ping-udp" {
		t.Fatalf("UDP reply = (%q, %v), want udp-ok:ping-udp", udpResp[:rn], err)
	}

	udpCancel()
	_ = tunSidePC.Close()
	select {
	case <-udpClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for NewPacketConnectionEx shutdown")
	}

	// Wrong credentials rejected on UDP ASSOCIATE.
	badPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badPC.Close()
	badClosed := make(chan error, 1)
	badHandler.NewPacketConnectionEx(ctx, S.NewPacketConn(badPC), M.ParseSocksaddr("127.0.0.1:53"), M.Socksaddr{}, func(err error) {
		badClosed <- err
	})
	select {
	case err := <-badClosed:
		if err == nil {
			t.Fatal("NewPacketConnectionEx unexpectedly succeeded with wrong password")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for failed auth NewPacketConnectionEx callback")
	}
}
