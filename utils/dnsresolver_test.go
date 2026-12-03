package utils

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSResolverResolveAddr(t *testing.T) {
	server := startTestDNSServer(t)
	resolver := NewDNSResolver([]string{server}, time.Minute)
	got, err := resolver.ResolveAddr(context.Background(), "example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if got != "192.0.2.55:443" {
		t.Fatalf("ResolveAddr = %q", got)
	}
}

func TestDNSResolverQueriesBothFamiliesBeforeEitherReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var servers []net.PacketConn
	var addresses []string
	for range 2 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		if err := pc.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		servers = append(servers, pc)
		addresses = append(addresses, pc.LocalAddr().String())
	}
	resolver := NewDNSResolver(addresses, time.Minute)
	type result struct {
		ips []net.IP
		err error
	}
	done := make(chan result, 1)
	go func() {
		ips, err := resolver.Resolve(ctx, "both.test")
		done <- result{ips, err}
	}()

	// Neither nameserver replies until the other has also received its query.
	type reply struct {
		server net.PacketConn
		peer   net.Addr
		wire   []byte
	}
	pending := make(map[uint16]reply)
	for _, pc := range servers {
		var buf [512]byte
		n, peer, err := pc.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("waiting for an independent query at %s: %v", pc.LocalAddr(), err)
		}
		var query dns.Msg
		if err := query.Unpack(buf[:n]); err != nil || len(query.Question) != 1 {
			t.Fatalf("upstream question: %+v, %v", query.Question, err)
		}
		q := query.Question[0]
		if q.Name != "both.test." || q.Qclass != dns.ClassINET {
			t.Fatalf("unexpected question: %+v", q)
		}
		h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 30}
		response := new(dns.Msg).SetReply(&query)
		switch q.Qtype {
		case dns.TypeA:
			response.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 17)}}
		case dns.TypeAAAA:
			response.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::17")}}
		default:
			t.Fatalf("unexpected question type %d", q.Qtype)
		}
		packet, err := response.Pack()
		if err != nil {
			t.Fatal(err)
		}
		pending[q.Qtype] = reply{pc, peer, packet}
	}
	for _, typ := range []uint16{dns.TypeAAAA, dns.TypeA} {
		r, ok := pending[typ]
		if !ok {
			t.Fatalf("neither server received %s", dns.Type(typ))
		}
		if _, err := r.server.WriteTo(r.wire, r.peer); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case r := <-done:
		if r.err != nil || len(r.ips) != 2 || r.ips[0].String() != "192.0.2.17" || r.ips[1].String() != "2001:db8::17" {
			t.Fatalf("Resolve = %v, %v", r.ips, r.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for _, tc := range []struct{ source, want string }{
		{"", "192.0.2.17:443"}, {"127.0.0.1", "192.0.2.17:443"}, {"::1", "[2001:db8::17]:443"},
	} {
		got, err := resolver.ResolveAddrFrom(ctx, "both.test:443", tc.source)
		if err != nil || got != tc.want {
			t.Errorf("source %q: dial address %q, want %q, error %v", tc.source, got, tc.want, err)
		}
	}
}

func TestDNSResolverNameCacheRefresh(t *testing.T) {
	const name = "dual.cache.test"
	const ttl = 2 * time.Second
	const (
		empty int32 = iota
		aliasOnly
		partial
		healthy
		bothFail
	)
	for _, tc := range []struct {
		family              uint16
		emptyRefresh        int32
		source, other, want string
	}{
		{dns.TypeA, empty, "127.0.0.1", "::1", "192.0.2.17:443"},
		{dns.TypeAAAA, aliasOnly, "::1", "127.0.0.1", "[2001:db8::17]:443"},
	} {
		t.Run(dns.Type(tc.family).String(), func(t *testing.T) {
			t.Parallel()
			var phase atomic.Int32
			server, counts := serveFamilyDNS(t, name+".", func(w dns.ResponseWriter, reply *dns.Msg, _ int32) {
				p, q := phase.Load(), reply.Question[0]
				switch {
				case p == bothFail || p != healthy && q.Qtype != tc.family:
					reply.Rcode = dns.RcodeServerFailure
					reply.Answer = nil
				case p == empty:
					reply.Answer = nil
				case p == aliasOnly:
					h := dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: q.Qclass, Ttl: 60}
					reply.Answer = []dns.RR{&dns.CNAME{Hdr: h, Target: "target.cache.test."}}
				}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			})
			resolver := NewDNSResolver([]string{server}, ttl)
			check := func(source, want string, each int32) {
				t.Helper()
				got, err := resolver.ResolveAddrFrom(t.Context(), name+":443", source)
				seen := counts()
				if got != want || (err != nil) != (want == "") || seen != [2]int32{each, each} {
					t.Fatalf("source %s: address %q, error %v, A/AAAA counts %v; want address %q and %d queries per family", source, got, err, seen, want, each)
				}
			}

			check(tc.source, "", 1)
			phase.Store(aliasOnly)
			check(tc.source, "", 2)
			phase.Store(partial)
			for range 2 {
				ips, err := resolver.Resolve(t.Context(), "Dual.Cache.Test.")
				if err != nil || len(ips) != 1 || net.JoinHostPort(ips[0].String(), "443") != tc.want {
					t.Fatalf("partial answer = %v, %v; want %s", ips, err, tc.want)
				}
				ips[0][len(ips[0])-1] ^= 0xff
				ips[0] = nil
			}
			phase.Store(healthy)
			check(tc.other, "", 3)
			check(tc.source, tc.want, 3)

			time.Sleep(ttl)
			phase.Store(bothFail)
			check(tc.source, "", 4)
			phase.Store(tc.emptyRefresh)
			check(tc.source, "", 5)
			phase.Store(healthy)
			check(tc.source, "", 5) // The same empty answer that was retried cold now has a TTL.
			time.Sleep(ttl)
			check(tc.source, tc.want, 6)
		})
	}
}

func TestDNSResolverConcurrentRefreshReplacesCachedEmptyAnswer(t *testing.T) {
	t.Parallel()
	const name = "overlap.cache.test"
	const target = name + ":443"
	const ttl = 3 * time.Second
	held := make(chan struct{}, 2)
	release := make(chan struct{})
	server, counts := serveFamilyDNS(t, name+".", func(w dns.ResponseWriter, reply *dns.Msg, attempt int32) {
		if attempt == 2 {
			held <- struct{}{}
			select {
			case <-release:
			case <-t.Context().Done():
				return
			}
		}
		switch {
		case reply.Question[0].Qtype == dns.TypeAAAA || attempt >= 3:
			reply.Answer = nil
		case attempt == 1:
			reply.Answer[0].(*dns.A).A = net.IPv4(192, 0, 2, 1)
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})
	resolver := NewDNSResolver([]string{server}, ttl)
	if got, err := resolver.ResolveAddr(t.Context(), target); err != nil || got != "192.0.2.1:443" {
		t.Fatalf("initial lookup returned %q, %v", got, err)
	}
	time.Sleep(ttl)

	// Finish both refreshes and cache reads before the newly published empty entry can expire.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var addr string
	var lookupErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		addr, lookupErr = resolver.ResolveAddr(ctx, target)
	}()
	t.Cleanup(func() { <-done })
	for range 2 {
		select {
		case <-held:
		case <-ctx.Done():
			t.Fatal("did not receive both questions from the first refresh")
		}
	}
	for _, step := range []string{"second refresh", "empty cache hit"} {
		got, err := resolver.ResolveAddr(ctx, target)
		if n := counts(); got != "" || !errors.Is(err, errDNSNoRecords) || n != [2]int32{3, 3} {
			t.Fatalf("%s: address %q, error %v, A/AAAA counts %v; want no records and [3 3]", step, got, err, n)
		}
	}
	close(release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("first refresh did not finish after its answers were released")
	}
	const want = "192.0.2.17:443"
	if addr != want || lookupErr != nil {
		t.Fatalf("in-flight refresh returned %q, %v; want %s from its A reply", addr, lookupErr, want)
	}
	got, err := resolver.ResolveAddr(ctx, target)
	if n := counts(); got != want || err != nil || n != [2]int32{3, 3} {
		t.Fatalf("cached positive answer %q, %v, A/AAAA counts %v; want %s and [3 3]", got, err, n, want)
	}
}

func TestDNSResolverCanceledFamilyLookup(t *testing.T) {
	const name = "cancel.cache.test"
	aSent, aaaaHeld := make(chan struct{}), make(chan struct{})
	server, counts := serveFamilyDNS(t, name+".", func(w dns.ResponseWriter, reply *dns.Msg, attempt int32) {
		if reply.Question[0].Qtype == dns.TypeAAAA && attempt == 1 {
			close(aaaaHeld)
			return
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
		if reply.Question[0].Qtype == dns.TypeA && attempt == 1 {
			close(aSent)
		}
	})
	resolver := NewDNSResolver([]string{server}, time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, err := resolver.Resolve(request, name)
		done <- err
	}()
	for _, ready := range []chan struct{}{aSent, aaaaHeld} {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("did not observe both DNS questions")
		}
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("interrupted resolution: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled DNS lookup did not return within one second")
	}
	ips, err := resolver.Resolve(ctx, name)
	if err != nil || len(ips) != 2 || counts() != [2]int32{2, 2} {
		t.Fatalf("fresh caller after cancellation: %v, %v; A/AAAA counts %v", ips, err, counts())
	}
	if _, err := resolver.Resolve(request, name); !errors.Is(err, context.Canceled) || counts() != [2]int32{2, 2} {
		t.Fatalf("already-canceled cache hit: error %v, A/AAAA counts %v", err, counts())
	}
}

// Each family has its own wire count. The handler can replace or withhold an answer.
func serveFamilyDNS(t *testing.T, name string, handle func(dns.ResponseWriter, *dns.Msg, int32)) (string, func() [2]int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var a, aaaa atomic.Int32
	started := make(chan struct{})
	server := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) }}
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		if len(query.Question) != 1 || query.Question[0].Name != name || query.Question[0].Qclass != dns.ClassINET {
			t.Errorf("unexpected DNS question: %v", query.Question)
			return
		}
		q := query.Question[0]
		h := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}
		reply := new(dns.Msg).SetReply(query)
		reply.RecursionAvailable = true
		switch q.Qtype {
		case dns.TypeA:
			reply.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 17)}}
			handle(w, reply, a.Add(1))
		case dns.TypeAAAA:
			reply.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::17")}}
			handle(w, reply, aaaa.Add(1))
		default:
			t.Errorf("unexpected DNS type %d", q.Qtype)
		}
	})
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		_ = pc.Close()
		t.Fatalf("start UDP DNS server: %v", err)
	}
	t.Cleanup(func() {
		if err := server.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return pc.LocalAddr().String(), func() [2]int32 { return [2]int32{a.Load(), aaaa.Load()} }
}

func startTestDNSServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			resp := make([]byte, len(query))
			copy(resp, query)
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0xc0, 0x0c)
			rr := make([]byte, 10)
			binary.BigEndian.PutUint16(rr[0:2], 1)
			binary.BigEndian.PutUint16(rr[2:4], 1)
			binary.BigEndian.PutUint32(rr[4:8], 60)
			binary.BigEndian.PutUint16(rr[8:10], 4)
			resp = append(resp, rr...)
			resp = append(resp, 192, 0, 2, 55)
			pc.WriteTo(resp, addr) //nolint:errcheck
		}
	}()
	return pc.LocalAddr().String()
}
