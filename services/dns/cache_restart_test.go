package dns

import (
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDNSCacheHitSurvivesRestartAndPreservesOtherWriter(t *testing.T) {
	const hot, changed, validated = "hot.restart.test.", "changed.restart.test.", "validated.restart.test."
	var lookups atomic.Uint32
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	resolver := &mdns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }}
	resolver.Handler = mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		q := req.Question[0]
		answer := new(mdns.Msg).SetReply(req)
		answer.AuthenticatedData = q.Name == validated
		answer.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: q.Qclass, Ttl: 47},
			A:   net.IPv4(192, 0, 2, byte(lookups.Add(1))),
		}}
		if err := w.WriteMsg(answer); err != nil {
			t.Error(err)
		}
	})
	done := make(chan error, 1)
	go func() { done <- resolver.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		_ = pc.Close()
		t.Fatalf("start resolver: %v", err)
	}
	t.Cleanup(func() {
		if err := resolver.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	file := filepath.Join(t.TempDir(), "cache.dat")
	start := func(lifetime time.Duration) *Service {
		t.Helper()
		s, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, DefaultMode: "direct",
			QueryServers: []string{pc.LocalAddr().String()}, CacheFile: file, CacheTTL: lifetime})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Stop)
		return s
	}
	query := func(s *Service, name string) byte {
		t.Helper()
		request := new(mdns.Msg).SetQuestion(name, mdns.TypeA)
		reply, _, err := (&mdns.Client{Timeout: 2 * time.Second}).Exchange(request, s.listeners[0].LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		if reply.Id != request.Id || len(reply.Answer) != 1 {
			t.Fatalf("unexpected reply for %s: %v", name, reply)
		}
		a, ok := reply.Answer[0].(*mdns.A)
		if !ok || a.Hdr.Ttl != 47 || a.A.To4() == nil {
			t.Fatalf("unexpected address or TTL for %s: %v", name, reply.Answer)
		}
		return a.A.To4()[3]
	}
	const initialTTL = 3 * time.Second
	writer := start(time.Minute) // Load the empty file before the seed service publishes its answers.
	seed := start(initialTTL)
	first, prior := query(seed, hot), query(seed, changed)
	authenticated := query(seed, validated)
	seed.Stop()
	originalDeadline := time.Now().Add(initialTTL)

	reader := start(time.Minute)
	if query(reader, hot) != first || query(reader, changed) != prior || query(reader, validated) != authenticated || lookups.Load() != 3 {
		t.Fatal("reopened service lost the seeded answers")
	}
	replacement := query(writer, changed)
	if replacement == prior || lookups.Load() != 4 {
		t.Fatal("independent writer did not fetch a new answer")
	}
	writer.Stop()
	reader.Stop()

	time.Sleep(time.Until(originalDeadline))
	restarted := start(time.Minute)
	if got := query(restarted, changed); got != replacement {
		t.Fatalf("a cache hit replaced the other writer's newer answer: got %d, want %d", got, replacement)
	}
	if got := query(restarted, hot); got != first || lookups.Load() != 4 {
		t.Fatalf("restarted hot lookup contacted the upstream: got %d, want %d, upstream lookups %d", got, first, lookups.Load())
	}
	if got := query(restarted, validated); got == authenticated || lookups.Load() != 5 {
		t.Fatalf("cached authenticated answer was renewed without an upstream lookup: got %d, lookups %d", got, lookups.Load())
	}
}
