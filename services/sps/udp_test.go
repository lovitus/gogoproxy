package sps

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/auth"
	svcsocks5 "goproxy/services/socks5"
	"goproxy/ss"
)

func TestSPSSocksUDPAssocDisabledByDefault(t *testing.T) {
	_, addr := startSPSTestService(t, Config{})
	conn := dialSPSSocks(t, addr)
	defer conn.Close()

	rep := requestSocksUDPAssociate(t, conn)
	if rep[1] != 0x07 {
		t.Fatalf("UDP ASSOCIATE reply = %d, want command-not-supported", rep[1])
	}
}

func TestSPSSocksUDPAssocFixedPortAndRelay(t *testing.T) {
	udpPort := freeUDPPort(t)
	_, addr := startSPSTestService(t, Config{UDPPort: udpPort})
	conn := dialSPSSocks(t, addr)
	defer conn.Close()

	rep := requestSocksUDPAssociate(t, conn)
	if rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE reply = %d, want success", rep[1])
	}
	if got := int(binary.BigEndian.Uint16(rep[8:10])); got != udpPort {
		t.Fatalf("UDP ASSOCIATE port = %d, want %d", got, udpPort)
	}

	target := startTestUDPEcho(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(udpPort)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(socksUDPDatagram(t, target, []byte("ping")), relayAddr); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	respTarget, payload, err := splitSocksUDPPacket(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if respTarget != target || string(payload) != "ping" {
		t.Fatalf("target=%q payload=%q", respTarget, payload)
	}
}

func TestSPSSocksFixedUDPPortSupportsConcurrentAssociations(t *testing.T) {
	udpPort := freeUDPPort(t)
	_, addr := startSPSTestService(t, Config{UDPPort: udpPort})
	target := startTestUDPEcho(t)
	type client struct {
		control net.Conn
		packet  net.PacketConn
		relay   *net.UDPAddr
	}
	clients := make([]client, 2)
	for i := range clients {
		packet, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer packet.Close()
		control := dialSPSSocks(t, addr)
		defer control.Close()
		reply := requestSocksUDPAssociateFrom(t, control, packet.LocalAddr().(*net.UDPAddr))
		if got := int(binary.BigEndian.Uint16(reply[8:10])); reply[1] != 0 || got != udpPort {
			t.Fatalf("client %d reply = %d, relay port = %d, want success on %d", i, reply[1], got, udpPort)
		}
		relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(udpPort)))
		if err != nil {
			t.Fatal(err)
		}
		clients[i] = client{control: control, packet: packet, relay: relay}
	}
	for i, client := range clients {
		payload := []byte(fmt.Sprintf("sps-fixed-%d", i))
		if _, err := client.packet.WriteTo(socksUDPDatagram(t, target, payload), client.relay); err != nil {
			t.Fatal(err)
		}
	}
	for i, client := range clients {
		_ = client.packet.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		n, _, err := client.packet.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		_, payload, err := splitSocksUDPPacket(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf("sps-fixed-%d", i); string(payload) != want {
			t.Fatalf("client %d payload = %q, want %q", i, payload, want)
		}
	}
}

func TestSPSSocksUDPAssocViaSocksParent(t *testing.T) {
	parentAddr := startSocks5UDPParent(t)
	svc, addr := startSPSTestService(t, Config{
		ParentAddrs: []string{parentAddr},
		ParentProto: "socks",
		UDPEnabled:  true,
		UDPFixed:    true,
	})
	udpPort := svc.fixedUDP.Addr().(*net.UDPAddr).Port
	conn := dialSPSSocks(t, addr)
	defer conn.Close()

	rep := requestSocksUDPAssociate(t, conn)
	if rep[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE reply = %d, want success", rep[1])
	}
	target := startTestUDPEcho(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(udpPort)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(socksUDPDatagram(t, target, []byte("parent")), relayAddr); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	respTarget, payload, err := splitSocksUDPPacket(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if respTarget != target || string(payload) != "parent" {
		t.Fatalf("target=%q payload=%q", respTarget, payload)
	}
}

func TestSPSSocksUDPAssociateCallsAuthAPIAgain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		udpStatus int
		reply     byte
	}{
		{"allowed", http.StatusNoContent, 0x00},
		{"denied", http.StatusForbidden, 0x02},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if q.Get("sps") != "1" || q.Get("service") != "socks" || q.Get("target") != "" {
					t.Error("unexpected SOCKS callback fields")
				}
				if calls.Add(1) == 1 {
					w.WriteHeader(http.StatusNoContent)
				} else {
					w.WriteHeader(tc.udpStatus)
				}
			}))
			defer api.Close()
			_, addr := startSPSTestService(t, Config{
				AuthURL: api.URL, AuthCache: time.Hour, AuthNoUser: true, UDPEnabled: true,
			})
			conn := dialSPSSocks(t, addr)
			defer conn.Close()
			rep := requestSocksUDPAssociate(t, conn)
			if rep[1] != tc.reply || calls.Load() != 2 {
				t.Fatalf("UDP reply %d after %d callbacks, want %d after 2", rep[1], calls.Load(), tc.reply)
			}
		})
	}
}

func TestUDPOutgoingPolicyControlsDirectDelivery(t *testing.T) {
	for _, mode := range []string{"socks", "sps"} {
		t.Run(mode, func(t *testing.T) {
			var outgoing atomic.Value
			outgoing.Store("127.0.0.1")
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("outgoing", outgoing.Load().(string))
				w.WriteHeader(http.StatusNoContent)
			}))
			defer api.Close()
			var address string
			if mode == "sps" {
				_, address = startSPSTestService(t, Config{UDPEnabled: true, AuthURL: api.URL, AuthNoUser: true})
			} else {
				address = freeTCPAddr(t)
				service, err := svcsocks5.New(svcsocks5.Config{LocalAddrs: []string{address},
					LocalType: "tcp", UDPEnabled: true, AuthURL: api.URL, AuthNoUser: true})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(service.Stop)
				if err := service.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			for _, source := range []string{"not-an-address", "127.0.0.1"} {
				t.Run(source, func(t *testing.T) {
					outgoing.Store(source)
					control := dialSPSSocks(t, address)
					defer control.Close()
					pc, relay := cascadeUDPAssociate(t, control)
					data := socksUDPDatagram(t, origin.LocalAddr().String(), []byte(source))
					if _, err := pc.WriteToUDP(data, relay); err != nil {
						t.Fatal(err)
					}
					wait := 2 * time.Second
					if source == "not-an-address" {
						wait = 400 * time.Millisecond
					}
					if err := origin.SetReadDeadline(time.Now().Add(wait)); err != nil {
						t.Fatal(err)
					}
					var buf [128]byte
					n, peer, err := origin.ReadFrom(buf[:])
					if source == "not-an-address" {
						if !errors.Is(err, os.ErrDeadlineExceeded) {
							t.Fatalf("origin received %d bytes from %v, error %v", n, peer, err)
						}
						return
					}
					if err != nil || string(buf[:n]) != source || peer.(*net.UDPAddr).IP.String() != source {
						t.Fatalf("origin received %q from %v, error %v", buf[:n], peer, err)
					}
					if _, err := origin.WriteTo(buf[:n], peer); err != nil {
						t.Fatal(err)
					}
					_ = pc.SetReadDeadline(time.Now().Add(wait))
					n, _, err = pc.ReadFromUDP(buf[:])
					if err != nil || string(buf[:n]) != string(data) {
						t.Fatalf("UDP reply %x, error %v", buf[:n], err)
					}
				})
			}
		})
	}
}

func TestSPSShadowsocksUDPViaSocksParent(t *testing.T) {
	if os.Getenv("SPS_SSUDP_PARENT_SERVER") == "1" {
		runSPSShadowsocksUDPViaSocksParentServer(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "TestSPSShadowsocksUDPViaSocksParent")
	cmd.Env = append(os.Environ(), "SPS_SSUDP_PARENT_SERVER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			t.Fatal(err)
		}
		t.Fatal("child did not print service address")
	}
	line := scanner.Text()

	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := ss.NewCipherSpec("aes-256-gcm", "secret")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := ss.WrapPacketConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	target := startTestUDPEcho(t)
	plain, err := ss.PacketWithAddr(target, []byte("ss-parent"))
	if err != nil {
		t.Fatal(err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", line)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(plain, udpAddr); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	respTarget, payload, err := ss.SplitPacket(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if respTarget != target || string(payload) != "ss-parent" {
		t.Fatalf("target=%q payload=%q", respTarget, payload)
	}
}

func runSPSShadowsocksUDPViaSocksParentServer(t *testing.T) {
	parentAddr := startSocks5UDPParent(t)
	svc, err := New(Config{
		LocalAddrs:   []string{"127.0.0.1:0"},
		LocalType:    "tcp",
		ParentAddrs:  []string{parentAddr},
		ParentProto:  "socks",
		SSMethod:     "aes-256-gcm",
		SSKey:        "secret",
		SSUDPEnabled: true,
		Timeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if len(svc.lners) != 1 {
		t.Fatalf("SPS listeners = %d, want 1", len(svc.lners))
	}
	fmt.Fprintln(os.Stdout, svc.lners[0].Addr().String())
	time.Sleep(10 * time.Second)
}

func startSPSTestService(t *testing.T, cfg Config) (*Service, string) {
	t.Helper()
	cfg.LocalAddrs = []string{"127.0.0.1:0"}
	cfg.LocalType = "tcp"
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	if len(svc.lners) != 1 {
		t.Fatalf("listeners = %d, want 1", len(svc.lners))
	}
	return svc, svc.lners[0].Addr().String()
}

func dialSPSSocks(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		t.Fatalf("greeting response = %v", resp)
	}
	return conn
}

func requestSocksUDPAssociate(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	return requestSocksUDPAssociateFrom(t, conn, nil)
}

func requestSocksUDPAssociateFrom(t *testing.T, conn net.Conn, source *net.UDPAddr) []byte {
	t.Helper()
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if source != nil {
		copy(req[4:8], source.IP.To4())
		binary.BigEndian.PutUint16(req[8:], uint16(source.Port))
	}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func socksUDPDatagram(t *testing.T, target string, payload []byte) []byte {
	t.Helper()
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	out := []byte{0, 0, 0}
	if ip4 := net.ParseIP(host).To4(); ip4 != nil {
		out = append(out, 0x01)
		out = append(out, ip4...)
	} else {
		out = append(out, 0x03, byte(len(host)))
		out = append(out, []byte(host)...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, uint16(port))
	out = append(out, pb...)
	return append(out, payload...)
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func startSocks5UDPParent(t *testing.T) string {
	t.Helper()
	svc, err := svcsocks5.New(svcsocks5.Config{
		LocalAddrs: []string{"127.0.0.1:0"},
		LocalType:  "tcp",
		UDPEnabled: true,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	addrs := svc.ListenerAddrs()
	if len(addrs) != 1 {
		t.Fatalf("SOCKS5 listeners = %d, want 1", len(addrs))
	}
	return addrs[0]
}

func TestSPSUDPGeoSiteRoutingWithoutGeoCountry(t *testing.T) {
	geoSiteFile := filepath.Join(t.TempDir(), "geosite.txt")
	if err := os.WriteFile(geoSiteFile, []byte("proxied.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{
		ParentAddrs: []string{"127.0.0.1:1080"},
		ParentProto: "socks",
		UDPEnabled:  true,
		GeoSiteFile: geoSiteFile,
		GeoCountry:  "",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	if svc.geoForceDirect(t.Context(), "sub.proxied.invalid:443", auth.Result{}) {
		t.Fatal("TCP GeoSite match should route via parent even when --geo-country is empty")
	}
	if !svc.geoForceDirect(t.Context(), "direct.invalid:443", auth.Result{}) {
		t.Fatal("TCP GeoSite non-match should route direct")
	}

	_, useParent, release, err := svc.selectUDPParent(t.Context(), "sub.proxied.invalid:53", "127.0.0.1:12345", auth.Result{}, proxyCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	release()
	if !useParent {
		t.Fatal("UDP GeoSite match should select parent even when --geo-country is empty")
	}

	_, useParent, release, err = svc.selectUDPParent(t.Context(), "direct.invalid:53", "127.0.0.1:12345", auth.Result{}, proxyCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	release()
	if useParent {
		t.Fatal("UDP GeoSite non-match should route direct")
	}
}

func TestSPSShadowsocksCustomUDPAddr(t *testing.T) {
	// Use a stream cipher in-process because go-shadowsocks2 AEAD shares a
	// process-wide salt replay filter between client and server (cross-process
	// AEAD --ssudp-addr is covered in acceptance/tunnel_cli_e2e.py).
	svc, tcpAddr := startSPSTestService(t, Config{
		SSMethod:     "aes-256-cfb",
		SSKey:        "custom-secret",
		SSUDPEnabled: true,
		SSUDPAddr:    "127.0.0.1:0",
	})
	if len(svc.ssListeners) != 1 {
		t.Fatalf("SS UDP listeners = %d, want 1", len(svc.ssListeners))
	}
	ssUDPAddr := svc.ssListeners[0].LocalAddr().String()
	if ssUDPAddr == tcpAddr {
		t.Fatalf("SS UDP addr %s matched TCP addr %s, want separate custom port", ssUDPAddr, tcpAddr)
	}
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := ss.NewCipherSpec("aes-256-cfb", "custom-secret")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := ss.WrapPacketConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	target := startTestUDPEcho(t)
	plain, err := ss.PacketWithAddr(target, []byte("custom-ssudp"))
	if err != nil {
		t.Fatal(err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp4", ssUDPAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(plain, udpAddr); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	respTarget, payload, err := ss.SplitPacket(buf[:n])
	if err != nil || respTarget != target || string(payload) != "custom-ssudp" {
		t.Fatalf("target=%q payload=%q err=%v", respTarget, payload, err)
	}
}

func TestSPSUDPPortCacheAndKeyRuleValidation(t *testing.T) {
	if svc, err := New(Config{UDPKeyRule: "invalid"}); err == nil {
		svc.Stop()
		t.Fatal("accepted invalid UDPKeyRule")
	}
	parentAddr := startSocks5UDPParent(t)
	_, addr := startSPSTestService(t, Config{
		ParentAddrs:  []string{parentAddr},
		ParentProto:  "socks",
		UDPEnabled:   true,
		UDPPortCache: true,
		UDPKeyRule:   "src-local",
	})
	control := dialSPSSocks(t, addr)
	defer control.Close()
	packet, relay := cascadeUDPAssociate(t, control)
	target := startTestUDPEcho(t)
	for i := range 2 {
		cascadeUDPExchange(t, packet, relay, target, fmt.Sprintf("sps-cached-%d", i))
	}
}
