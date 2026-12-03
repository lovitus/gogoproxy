package dns

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSListenerWaitsForMatchingNegativeAnswer(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, DefaultMode: "direct",
		QueryServers: []string{upstream.LocalAddr().String()}, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	client, err := net.Dial("udp4", svc.listeners[0].LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	_ = upstream.SetDeadline(deadline)
	_ = client.SetDeadline(deadline)
	query := testDNSQuery("missing.example", 1)
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	n, peer, err := upstream.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], query) {
		t.Fatalf("upstream query %x, error %v", buf[:n], err)
	}
	want := bytes.Clone(query)
	want[2], want[3] = 0x81, 0x83 // QR, RD, RA, NXDOMAIN
	wrongID, wrongQuestion, wrongType := bytes.Clone(want), bytes.Clone(want), bytes.Clone(want)
	wrongID[0]++
	wrongQuestion[13] = 'z'
	wrongType[len(wrongType)-3] = 28
	incompleteTXT := bytes.Clone(want)
	incompleteTXT[3], incompleteTXT[7] = 0x80, 1
	// The RR envelope is intact, but the TXT string is shorter than its length byte.
	incompleteTXT = append(incompleteTXT, 0xc0, 12, 0, byte(mdns.TypeTXT), 0, 1, 0, 0, 0, 60, 0, 2, 3, 'a')
	for _, packet := range [][]byte{wrongID, wrongQuestion, wrongType, incompleteTXT, want} {
		if _, err := upstream.WriteTo(packet, peer); err != nil {
			t.Fatal(err)
		}
	}
	n, err = client.Read(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("received %x, want upstream NXDOMAIN %x, error %v", buf[:n], want, err)
	}
}

func TestDNSWildcardReplyUsesQueriedIP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses the Linux 127/8 loopback route and packet information")
	}
	svc, err := New(Config{LocalAddrs: []string{"0.0.0.0:0"}, DefaultMode: "direct",
		HostsFile: "str://192.0.2.42 wildcard.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	port := svc.listeners[0].LocalAddr().(*net.UDPAddr).Port
	want := make(map[uint16]*net.UDPAddr)
	for i := 1; i <= 2; i++ {
		query := testDNSQuery("wildcard.test", mdns.TypeA)
		binary.BigEndian.PutUint16(query, uint16(i))
		dest := &net.UDPAddr{IP: net.IPv4(127, 0, 0, byte(i)), Port: port}
		want[uint16(i)] = dest
		if _, err := client.WriteToUDP(query, dest); err != nil {
			t.Fatal(err)
		}
	}
	for len(want) != 0 {
		var buf [512]byte
		n, peer, err := client.ReadFromUDP(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		var reply mdns.Msg
		if err := reply.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		dest := want[reply.Id]
		if dest == nil || !peer.IP.Equal(dest.IP) || peer.Port != dest.Port {
			t.Fatalf("query ID %d addressed to %v got a reply from %v", reply.Id, dest, peer)
		}
		if !reply.Response || reply.Rcode != mdns.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("unexpected DNS reply: %v", &reply)
		}
		a, ok := reply.Answer[0].(*mdns.A)
		if !ok || a.Hdr.Name != "wildcard.test." || !a.A.Equal(net.IPv4(192, 0, 2, 42)) {
			t.Fatalf("unexpected hosts answer: %v", reply.Answer)
		}
		delete(want, reply.Id)
	}
}

func TestDNSListenerReturnsDirectRefusedWithSilentResolvers(t *testing.T) {
	const name = "direct-race.example"
	deadline := time.Now().Add(5 * time.Second)
	var resolvers [3]net.PacketConn
	for i := range resolvers {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		if err := pc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		resolvers[i] = pc
	}
	// Both the -q race and the enclosing forward rule have a silent candidate.
	cfg := Config{
		DefaultMode:  "direct",
		QueryServers: []string{resolvers[0].LocalAddr().String(), resolvers[1].LocalAddr().String()},
		ForwardFile:  "str://" + name + " direct " + resolvers[2].LocalAddr().String(),
	}
	query := testDNSQuery(name, 1)
	client := startDNSListenerQuery(t, cfg, query, deadline)
	var buf [512]byte
	var fastPeer net.Addr
	for i, resolver := range resolvers {
		n, peer, err := resolver.ReadFrom(buf[:])
		if err != nil || !bytes.Equal(buf[:n], query) {
			t.Fatalf("resolver %d received %x, want %x, error %v", i, buf[:n], query, err)
		}
		if i == 0 {
			fastPeer = peer
		}
	}
	want := bytes.Clone(query)
	want[2], want[3] = 0x81, 0x80|mdns.RcodeRefused
	if _, err := resolvers[0].WriteTo(want, fastPeer); err != nil {
		t.Fatal(err)
	}
	n, err := client.Read(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("client received %x, want empty REFUSED %x while other resolvers are silent, error %v", buf[:n], want, err)
	}
}

func TestDNSListenerRacesResolversAndClosesSilentTCPPeer(t *testing.T) {
	for _, tc := range []struct {
		name, proto       string
		fastCode, winCode int
	}{
		{"raw-SERVFAIL-then-NXDOMAIN", "dns", mdns.RcodeServerFailure, mdns.RcodeNameError},
		{"raw-BADVERS-then-NXDOMAIN", "dns", mdns.RcodeBadVers, mdns.RcodeNameError},
		{"http-empty-NOERROR-then-CNAME", "http", mdns.RcodeSuccess, mdns.RcodeServerFailure},
		{"socks-empty-BADVERS-then-CNAME", "socks", mdns.RcodeBadVers, mdns.RcodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.Now().Add(5 * time.Second)
			var resolvers [3]*net.TCPListener
			cfg := Config{DefaultMode: "proxy", ParentProto: tc.proto, ParentType: "tcp"}
			proxyTargets := make(map[string]string)
			for i := range resolvers {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { ln.Close() })
				if err := ln.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				resolvers[i] = ln
				if tc.proto == "dns" {
					cfg.ParentAddrs = append(cfg.ParentAddrs, ln.Addr().String())
					continue
				}
				// Only the parent maps this loopback alias to the resolver's listener.
				alias := fmt.Sprintf("127.0.0.2:%d", ln.Addr().(*net.TCPAddr).Port)
				cfg.QueryServers = append(cfg.QueryServers, alias)
				proxyTargets[alias] = ln.Addr().String()
			}
			dialer := net.Dialer{Deadline: deadline}
			dial := func(network, address string) (net.Conn, error) {
				target, ok := proxyTargets[address]
				if !ok {
					return nil, fmt.Errorf("unexpected DNS proxy target %q", address)
				}
				return dialer.Dial(network, target)
			}
			switch tc.proto {
			case "http":
				cfg.ParentAddrs = []string{startHTTPConnectProxy(t, dial)}
			case "socks":
				cfg.ParentAddrs = []string{startSocks5ConnectProxy(t, dial)}
			}

			request := new(mdns.Msg).SetQuestion("race.example.", mdns.TypeA)
			if tc.fastCode == mdns.RcodeBadVers {
				request.SetEdns0(1232, false).IsEdns0().SetVersion(1)
			}
			query, err := request.Pack()
			if err != nil {
				t.Fatal(err)
			}
			client := startDNSListenerQuery(t, cfg, query, deadline)
			var peers [3]*mdns.Conn
			for i, ln := range resolvers {
				c, err := ln.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				if err := c.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				peers[i] = &mdns.Conn{Conn: c}
				frame, err := peers[i].ReadMsgHeader(nil)
				if err != nil || !bytes.Equal(frame, query) {
					t.Fatalf("resolver %d received %x, want %x, error %v", i, frame, query, err)
				}
			}

			fast := new(mdns.Msg).SetRcode(request, tc.fastCode)
			winner := new(mdns.Msg).SetRcode(request, tc.winCode)
			fast.RecursionAvailable, winner.RecursionAvailable = true, true
			if opt := request.IsEdns0(); opt != nil {
				fast.SetEdns0(opt.UDPSize(), false)
				winner.SetEdns0(opt.UDPSize(), false).IsEdns0().SetVersion(opt.Version())
			}
			if tc.proto != "dns" {
				winner.Answer = []mdns.RR{&mdns.CNAME{
					Hdr:    mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
					Target: "alias.example.",
				}}
			}
			if err := peers[0].WriteMsg(fast); err != nil {
				t.Fatal(err)
			}
			// Keep the later reply behind the end of the first TCP exchange.
			var buf [512]byte
			if _, err := peers[0].Conn.Read(buf[:]); err != io.EOF {
				t.Fatalf("first resolver exchange did not finish: %v", err)
			}
			want, err := winner.Pack()
			if err != nil {
				t.Fatal(err)
			}
			_, sendErr := peers[1].Write(want)
			n, err := client.Read(buf[:])
			if !bytes.Equal(buf[:n], want) || err != nil || sendErr != nil {
				t.Fatalf("client received %x, want %x (send later reply: %v, read UDP: %v)", buf[:n], want, sendErr, err)
			}
			if _, err := peers[2].Conn.Read(buf[:]); err != io.EOF {
				t.Fatalf("silent resolver remained connected after client reply: %v", err)
			}
		})
	}
}

func startDNSListenerQuery(t *testing.T, cfg Config, query []byte, deadline time.Time) net.Conn {
	t.Helper()
	cfg.LocalAddrs = []string{"127.0.0.1:0"}
	cfg.Timeout = time.Minute // The silent resolver must outlive the client's read deadline.
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	client, err := net.Dial("udp4", svc.listeners[0].LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	return client
}

func TestDNSDirectRetriesTruncatedAnswerOnSameServer(t *testing.T) {
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	server := tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	cfg := Config{LocalAddrs: []string{"127.0.0.1:0"}, DefaultMode: "direct",
		QueryServers: []string{server}, Timeout: 3 * time.Second}
	if runtime.GOOS == "linux" {
		cfg.DNSInterface = "lo"
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	client, err := net.Dial("udp4", svc.listeners[0].LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(4 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = tcp.SetDeadline(deadline)
	_ = udp.SetDeadline(deadline)
	query := testDNSLabels(mdns.TypeTXT, "Office.Printer", "_ipp", "_tcp", "example")
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	n, peer, err := udp.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], query) {
		t.Fatalf("UDP query %x, error %v", buf[:n], err)
	}
	wrong := testDNSQuery("Office.Printer._ipp._tcp.example", mdns.TypeTXT)
	wrong[2], wrong[3] = 0x81, 0x83
	truncated := testDNSLabels(mdns.TypeTXT, "office.printer", "_ipp", "_tcp", "example")
	truncated[2] |= 0x82 // QR and TC, with the same question in lower case
	for _, packet := range [][]byte{wrong, truncated} {
		if _, err := udp.WriteTo(packet, peer); err != nil {
			t.Fatal(err)
		}
	}
	stream, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(deadline)
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	frame = append(frame, query...)
	if _, err := io.ReadFull(stream, buf[:len(frame)]); err != nil || !bytes.Equal(buf[:len(frame)], frame) {
		t.Fatalf("TCP query %x, error %v", buf[:len(frame)], err)
	}
	want := bytes.Clone(query)
	want[2], want[3], want[7] = 0x81, 0x80, 1
	// The TXT answer's compressed owner points to the original single label.
	want = append(want, 0xc0, 12, 0, byte(mdns.TypeTXT), 0, 1, 0, 0, 0, 60, 0, 4, 3, 'i', 'p', 'p')
	if _, err := stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(want))), want...)); err != nil {
		t.Fatal(err)
	}
	n, err = client.Read(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("final response %x, error %v", buf[:n], err)
	}
	udp.Close()
	tcp.Close()
	query[1]++
	want[1] = query[1]
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	n, err = client.Read(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("cached response %x, want %x, error %v", buf[:n], want, err)
	}
}

func TestHostsResponse(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	entries := `192.0.2.10 example.com *.internal
192.0.2.11 *.printer.svc.test
192.0.2.14 caf?\.printer.svc.test
192.0.2.12 *.svc.test
192.0.2.15 office\ #printer.svc.test second-alias.test # local instances
2001:db8::7 office\.green.svc.test
`
	if err := os.WriteFile(hosts, []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{HostsFile: hosts})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		labels []string
		typ    uint16
		owner  string
		addr   string
	}{
		{[]string{"example", "com"}, mdns.TypeA, "example.com.", "192.0.2.10"},
		{[]string{"Office", "Printer", "svc", "test"}, mdns.TypeA, "Office.Printer.svc.test.", "192.0.2.11"},
		{[]string{"Office.Printer", "svc", "test"}, mdns.TypeA, `Office\.Printer.svc.test.`, "192.0.2.12"},
		{[]string{"Office.Green", "svc", "test"}, mdns.TypeAAAA, `Office\.Green.svc.test.`, "2001:db8::7"},
		{[]string{"Caf\u00e9.Printer", "svc", "test"}, mdns.TypeA, `Caf\195\169\.Printer.svc.test.`, "192.0.2.14"},
		{[]string{"Office #Printer", "svc", "test"}, mdns.TypeA, `Office\ #Printer.svc.test.`, "192.0.2.15"},
		{[]string{"second-alias", "test"}, mdns.TypeA, "second-alias.test.", "192.0.2.15"},
	} {
		query := testDNSLabels(tc.typ, tc.labels...)
		resp, err := svc.forwardQuery(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		var reply mdns.Msg
		if err := reply.Unpack(resp); err != nil {
			t.Fatal(err)
		}
		if !reply.Response || reply.Id != binary.BigEndian.Uint16(query) || reply.Rcode != mdns.RcodeSuccess ||
			len(reply.Question) != 1 || reply.Question[0] != (mdns.Question{Name: tc.owner, Qtype: tc.typ, Qclass: mdns.ClassINET}) ||
			len(reply.Answer) != 1 || reply.Answer[0].Header().Name != tc.owner {
			t.Fatalf("hosts reply for %s: %v", tc.owner, &reply)
		}
		var ip net.IP
		switch answer := reply.Answer[0].(type) {
		case *mdns.A:
			ip = answer.A
		case *mdns.AAAA:
			ip = answer.AAAA
		}
		if !ip.Equal(net.ParseIP(tc.addr)) || reply.Answer[0].Header().Rrtype != tc.typ {
			t.Fatalf("hosts address for %s: %v, want %s", tc.owner, reply.Answer, tc.addr)
		}
	}
}

func TestHostsResponseWithEDNSHasValidSectionOrder(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	cfg := Config{HostsFile: "str://192.0.2.44 edns.example", DefaultMode: "direct", QueryServers: []string{upstream.LocalAddr().String()}}
	name := dnsmessage.MustNewName("edns.example.")
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := builder.StartAdditionals(); err != nil {
		t.Fatal(err)
	}
	root := dnsmessage.MustNewName(".")
	if err := builder.OPTResource(
		dnsmessage.ResourceHeader{Name: root, Type: dnsmessage.TypeOPT, Class: 1232},
		dnsmessage.OPTResource{},
	); err != nil {
		t.Fatal(err)
	}
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	client := startDNSListenerQuery(t, cfg, query, time.Now().Add(5*time.Second))
	var buf [512]byte
	n, err := client.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if !header.Response || !header.RecursionAvailable || header.ID != 42 {
		t.Fatalf("unexpected response header: %+v", header)
	}
	if _, err := parser.AllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := parser.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	if len(answers) != 1 {
		t.Fatalf("answers = %d, want 1", len(answers))
	}
	a, ok := answers[0].Body.(*dnsmessage.AResource)
	if !ok || net.IP(a.A[:]).String() != "192.0.2.44" {
		t.Fatalf("unexpected A answer: %#v", answers[0])
	}
	// Both an unfinished OPT and an entirely missing OPT still declare one additional record.
	for _, size := range []int{len(query) - 1, len(query) - 11} {
		query[1]++
		if _, err := client.Write(query[:size]); err != nil {
			t.Fatal(err)
		}
		n, err := client.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		var reply mdns.Msg
		if err := reply.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		if !reply.Response || reply.Id != binary.BigEndian.Uint16(query) || reply.Rcode != mdns.RcodeFormatError ||
			len(reply.Question) != 1 || reply.Question[0] != (mdns.Question{Name: "edns.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}) ||
			len(reply.Answer)+len(reply.Ns)+len(reply.Extra) != 0 {
			t.Fatalf("truncated EDNS request of %d bytes: got %v", size, &reply)
		}
	}
}

func TestForwardServers(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "resolve.rules")
	entries := `*.example 127.0.0.1:5353,8.8.8.8
office\ #printer.test 127.0.0.1#5354	# exact
{one\044two,three}.alternate.test proxy
node[1\-3].range.test direct
`
	if err := os.WriteFile(rules, []byte(entries), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{ForwardFile: rules})
	if err != nil {
		t.Fatal(err)
	}
	servers := svc.forwardServers("a.example.")
	if len(servers) != 2 || servers[0] != "127.0.0.1:5353" || servers[1] != "8.8.8.8:53" {
		t.Fatalf("unexpected servers: %#v", servers)
	}
	servers = svc.forwardServers(`Office\032#Printer.test.`)
	if len(servers) != 1 || servers[0] != "127.0.0.1:5354" || len(svc.forwardServers("#printer.test.")) != 0 {
		t.Fatalf("unexpected routing for escaped DNS name: %v", servers)
	}
	for name, want := range map[string]string{
		"one,two.alternate.test": "proxy", "one.alternate.test": "", "three.alternate.test": "proxy",
		"node-.range.test": "direct", "node2.range.test": "",
	} {
		got := svc.forwardServers(name)
		if (len(got) == 0 && want != "") || (len(got) > 0 && (len(got) != 1 || got[0] != want)) {
			t.Errorf("forwardServers(%q) = %v, want %q", name, got, want)
		}
	}
}

func TestHostsAndForwardSupportEncodedSpecs(t *testing.T) {
	hosts := "base64://" + base64.StdEncoding.EncodeToString([]byte("192.0.2.20 **.internal\n"))
	forwards := "base64://" + base64.StdEncoding.EncodeToString([]byte("*.example direct,8.8.8.8#5353\n"))
	svc, err := New(Config{HostsFile: hosts, ForwardFile: forwards})
	if err != nil {
		t.Fatal(err)
	}
	answer, ok := svc.hostsResponse(testDNSQuery("a.b.internal", 1), "a.b.internal.", 1)
	if !ok || !bytes.HasSuffix(answer, net.ParseIP("192.0.2.20").To4()) {
		t.Fatalf("wildcard hosts reply = %x", answer)
	}
	servers := svc.forwardServers("one.example")
	if len(servers) != 2 || servers[0] != "direct" || servers[1] != "8.8.8.8:5353" {
		t.Fatalf("forward servers = %#v", servers)
	}
}

func TestDNSWildcardLevels(t *testing.T) {
	spec := `str://**.example.com proxy,*.one.test direct,api?.branch.test system,Exact.Example.Com direct,*.printer.svc.test system,*.svc.test direct,lab\.east.archive.test proxy,user@office.test direct,\042.key.test system,*.key.test direct,a\000b.test system,a\.b.test proxy`
	svc, err := New(Config{ForwardFile: spec})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, want string }{
		{"a.b.example.com.", "proxy"}, {"one.example.com", "proxy"}, {"example.com", ""},
		{"exact.example.com.", "direct"}, {"a.one.test", "direct"}, {"a.b.one.test", ""},
		{"one.test", ""}, {"api7.branch.test", "system"}, {"api12.branch.test", ""},
		{`lab\.printer.svc.test.`, "direct"}, {"lab.printer.svc.test.", "system"},
		{`lab\.east.archive.test.`, "proxy"}, {"lab.east.archive.test.", ""},
		{`user\@office.test.`, "direct"}, {"*.key.test.", "system"}, {"other.key.test.", "direct"},
		{`a\000b.test.`, "system"}, {`a\.b.test.`, "proxy"}, {`a\\000b.test.`, ""},
	} {
		if got := svc.forwardServers(tc.name); (len(got) == 0 && tc.want != "") ||
			(len(got) != 0 && (len(got) != 1 || got[0] != tc.want)) {
			t.Errorf("forwardServers(%q) = %v, want %q", tc.name, got, tc.want)
		}
	}
}

func TestForwardDirectResolver(t *testing.T) {
	dnsAddr := startTestDNSUDP(t)
	svc, err := New(Config{QueryServers: []string{dnsAddr}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	query := testDNSQuery("example.com", 1)
	response, err := svc.queryForwardResolvers(context.Background(), query, "example.com.", 1, []string{"direct"})
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.IP(response[len(response)-4:]).String(); ip != "203.0.113.9" {
		t.Fatalf("answer IP = %s", ip)
	}
}

func TestEnsurePortSupportsDocumentedHashSyntax(t *testing.T) {
	if got := ensurePort("8.8.8.8#5353", "53"); got != "8.8.8.8:5353" {
		t.Fatalf("ensurePort = %q", got)
	}
}

func TestDNSIPFilter(t *testing.T) {
	deny := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(deny, []byte("127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{IPDenyFile: deny})
	if err != nil {
		t.Fatal(err)
	}
	if svc.ipFilt.Allow("127.0.0.1:53000") {
		t.Fatal("expected denied IP to be blocked")
	}
}

func TestDNSParentEncryptKeyOverridesEncryptKey(t *testing.T) {
	svc, err := New(Config{EncryptKey: "local", ParentEncryptKey: "parent"})
	if err != nil {
		t.Fatal(err)
	}
	if got := svc.parentEncryptKey(); got != "parent" {
		t.Fatalf("parentEncryptKey = %q, want parent", got)
	}
	svc.cfg.ParentEncryptKey = ""
	if got := svc.parentEncryptKey(); got != "local" {
		t.Fatalf("fallback parentEncryptKey = %q, want local", got)
	}
}

func TestDNSProxyModeUsesHTTPParent(t *testing.T) {
	dnsAddr := startTestDNSTCP(t)
	parentAddr := startHTTPConnectProxy(t, net.Dial)
	svc, err := New(Config{
		ParentAddrs:  []string{parentAddr},
		ParentProto:  "http",
		ParentType:   "tcp",
		QueryServers: []string{dnsAddr},
		DefaultMode:  "proxy",
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := svc.forwardQuery(context.Background(), testDNSQuery("example.com", 1))
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.IP(resp[len(resp)-4:]).String(); ip != "198.51.100.7" {
		t.Fatalf("answer IP = %s", ip)
	}
}

func TestDNSProxyModeUsesSocksParent(t *testing.T) {
	dnsAddr := startTestDNSTCP(t)
	parentAddr := startSocks5ConnectProxy(t, net.Dial)
	svc, err := New(Config{
		ParentAddrs:  []string{parentAddr},
		ParentProto:  "socks",
		ParentType:   "tcp",
		QueryServers: []string{dnsAddr},
		DefaultMode:  "proxy",
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := svc.forwardQuery(context.Background(), testDNSQuery("example.com", 1))
	if err != nil {
		t.Fatal(err)
	}
	if ip := net.IP(resp[len(resp)-4:]).String(); ip != "198.51.100.7" {
		t.Fatalf("answer IP = %s", ip)
	}
}

func testDNSQuery(name string, qtype uint16) []byte {
	return testDNSLabels(qtype, splitName(name)...)
}

func testDNSLabels(qtype uint16, labels ...string) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, part := range labels {
		msg = append(msg, byte(len(part)))
		msg = append(msg, []byte(part)...)
	}
	msg = append(msg, 0)
	buf := make([]byte, 4)
	binary.BigEndian.PutUint16(buf[0:2], qtype)
	binary.BigEndian.PutUint16(buf[2:4], 1)
	return append(msg, buf...)
}

func startTestDNSTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				resp, err := buildDNSResponse(query, [][]byte{net.IPv4(198, 51, 100, 7).To4()}, 1, 60)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
				if _, err := c.Write(lenBuf[:]); err != nil {
					return
				}
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startTestDNSUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		query := make([]byte, 4096)
		n, addr, err := pc.ReadFrom(query)
		if err != nil {
			return
		}
		response, err := buildDNSResponse(query[:n], [][]byte{net.IPv4(203, 0, 113, 9).To4()}, 1, 60)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(response, addr)
	}()
	return pc.LocalAddr().String()
}

func startHTTPConnectProxy(t *testing.T, dial func(string, string) (net.Conn, error)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unavailable", http.StatusInternalServerError)
			return
		}
		client, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		_ = brw.Flush()
		target, err := dial("tcp", r.Host)
		if err != nil {
			fmt.Fprintf(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			client.Close()
			return
		}
		if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			client.Close()
			target.Close()
			return
		}
		pipeConns(client, target)
	})}
	go srv.Serve(ln) //nolint:errcheck
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func startSocks5ConnectProxy(t *testing.T, dial func(string, string) (net.Conn, error)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSocks5Connect(t, conn, dial)
		}
	}()
	return ln.Addr().String()
}

func handleSocks5Connect(t *testing.T, conn net.Conn, dial func(string, string) (net.Conn, error)) {
	t.Helper()
	br := bufio.NewReader(conn)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 0x05 {
		conn.Close()
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil || bytes.IndexByte(methods, 0x00) < 0 {
		conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		conn.Close()
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 || req[1] != 0x01 || req[2] != 0x00 {
		conn.Close()
		return
	}
	target, err := readSocks5Target(br, req[3])
	if err != nil {
		conn.Close()
		return
	}
	upstream, err := dial("tcp", target)
	if err != nil {
		conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
		conn.Close()
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		conn.Close()
		upstream.Close()
		return
	}
	pipeConns(conn, upstream)
}

func readSocks5Target(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	default:
		return "", fmt.Errorf("unsupported atyp %d", atyp)
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(portBuf[:]))), nil
}

func pipeConns(a, b net.Conn) {
	go func() {
		defer a.Close()
		defer b.Close()
		io.Copy(a, b) //nolint:errcheck
	}()
	go func() {
		defer a.Close()
		defer b.Close()
		io.Copy(b, a) //nolint:errcheck
	}()
}

func splitName(name string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			parts = append(parts, name[start:i])
			start = i + 1
		}
	}
	if start < len(name) {
		parts = append(parts, name[start:])
	}
	return parts
}
