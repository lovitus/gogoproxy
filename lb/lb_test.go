package lb

import (
	"net"
	"testing"
	"time"
)

func TestBalancerStrategiesAndClose(t *testing.T) {
	ready := func(method Method, byTarget bool) *Balancer {
		b := New([]string{"127.0.0.1:1", "127.0.0.1:2"}, method, byTarget, false, time.Hour, time.Second)
		t.Cleanup(b.Close)
		for _, u := range b.upstreams {
			u.SetAlive(true)
		}
		return b
	}
	round := ready(RoundRobin, false)
	if first, second := round.Select("a", "x"), round.Select("a", "x"); first == nil || second == nil || first == second {
		t.Fatalf("round robin did not rotate: %v %v", first, second)
	}

	hash := ready(Hash, true)
	want := hash.Select("client-a", "target")
	for range 10 {
		if got := hash.Select("client-b", "target"); got != want {
			t.Fatal("target hash selection was not stable")
		}
	}

	least := ready(LeastConn, false)
	first := least.Select("", "")
	first.AddConn(3)
	if got := least.Select("", ""); got == first {
		t.Fatal("least-connection selected the busier upstream")
	}
	least.Close()
	least.Close()
	select {
	case <-least.stopped:
	default:
		t.Fatal("Close did not stop balancer")
	}
}

func TestValidMethod(t *testing.T) {
	for _, method := range []Method{"", RoundRobin, LeastConn, LeastTime, Hash, Weight} {
		if !ValidMethod(method) {
			t.Fatalf("documented method %q was rejected", method)
		}
	}
	if ValidMethod("typo") {
		t.Fatal("invalid method was accepted")
	}
}

func TestBalancerParsesWeights(t *testing.T) {
	b := New([]string{"127.0.0.1:1?w=2", "127.0.0.1:2?w=5"}, Weight, false, false, 0, 0)
	defer b.Close()
	if len(b.upstreams) != 2 || b.upstreams[0].Addr != "127.0.0.1:1" || b.upstreams[0].Weight != 2 || b.upstreams[1].Weight != 5 {
		t.Fatalf("upstreams = %+v", b.upstreams)
	}
}

func TestHashAffinitySurvivesPortAndHealthChanges(t *testing.T) {
	endpoints := []string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4"}
	for _, byTarget := range []bool{false, true} {
		b := New(endpoints, Hash, byTarget, false, time.Hour, time.Second)
		for _, tc := range []struct {
			addr string
			down int
			want int
		}{
			{"192.0.2.15:1100", -1, 2},
			{"192.0.2.15:1101", 0, 2},
			{"192.0.2.15:1101", 2, 3},
			{"[2001:db8::23]:1101", 3, 0},
			{"lb.example.test:443", -1, 3},
		} {
			for i, u := range b.upstreams {
				u.SetAlive(i != tc.down)
			}
			client, target := tc.addr, "127.0.0.1:80"
			if byTarget {
				client, target = target, client
			}
			if got := b.Select(client, target).Addr; got != endpoints[tc.want] {
				t.Errorf("target hash %t, %s, down %d: selected %s, want %s", byTarget, tc.addr, tc.down, got, endpoints[tc.want])
			}
		}
		b.Close()
	}
}

func TestLoadSelectionWithLiveConnections(t *testing.T) {
	for _, tc := range []struct {
		method        Method
		first, second int64
		want          int
	}{
		{Weight, 0, 0, 1},
		{Weight, 1, 4, 0}, // 1/2 < 4/3, using integer division.
		{Weight, 2, 5, 1}, // Both have one whole group of connections.
		{Weight, 4, 2, 1},
		{LeastConn, 1, 1, 1},
		{LeastConn, 1, 2, 0},
	} {
		b := New([]string{"127.0.0.1:1?w=2", "127.0.0.1:2?w=3"}, tc.method, false, false, time.Hour, time.Second)
		for _, u := range b.upstreams {
			u.SetAlive(true)
		}
		b.upstreams[0].AddConn(tc.first)
		b.upstreams[1].AddConn(tc.second)
		if got := b.Select("", ""); got != b.upstreams[tc.want] {
			t.Errorf("%s with counts %d,%d selected %s, want %s", tc.method, tc.first, tc.second, got.Addr, b.upstreams[tc.want].Addr)
		}
		b.Close()
	}
}

func TestLeastTimeSelectsLowestObservedRTT(t *testing.T) {
	b := New([]string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3"}, LeastTime, false, false, time.Hour, time.Second)
	defer b.Close()
	for _, u := range b.upstreams {
		u.SetAlive(true)
	}
	b.upstreams[0].SetRTT(80 * time.Millisecond)
	b.upstreams[1].SetRTT(20 * time.Millisecond)
	b.upstreams[2].SetRTT(50 * time.Millisecond)
	if got := b.Select("client", "target"); got != b.upstreams[1] {
		t.Fatalf("least-time selected %s, want %s", got.Addr, b.upstreams[1].Addr)
	}
	b.upstreams[1].SetAlive(false)
	if got := b.Select("client", "target"); got != b.upstreams[2] {
		t.Fatalf("least-time selected unavailable or slower parent %s, want %s", got.Addr, b.upstreams[2].Addr)
	}
}

func TestBalancerParsesDocumentedFragmentWeightsAndPreservesQuery(t *testing.T) {
	b := New([]string{
		"http://127.0.0.1:1/a%2fb?z=%20&parent-type=ws&%77eight=2&a=+&z=%2f",
		"socks5://127.0.0.1:2#5",
		"127.0.0.1:3/path?z=1&a=2#7",
	}, Weight, false, false, 0, 0)
	defer b.Close()
	if got := b.upstreams[0]; got.Weight != 2 || got.Addr != "http://127.0.0.1:1/a%2fb?z=%20&parent-type=ws&a=+&z=%2f" {
		t.Fatalf("first upstream = %+v", got)
	}
	if got := b.upstreams[1]; got.Weight != 5 || got.Addr != "socks5://127.0.0.1:2" {
		t.Fatalf("second upstream = %+v", got)
	}
	if got := b.upstreams[2]; got.Weight != 7 || got.Addr != "127.0.0.1:3/path?z=1&a=2" {
		t.Fatalf("third upstream = %+v", got)
	}
}

func TestBalancerInvalidPartialWeightsFallBackToUniform(t *testing.T) {
	b := New([]string{"127.0.0.1:1#9", "127.0.0.1:2"}, Weight, false, false, 0, 0)
	defer b.Close()
	if b.upstreams[0].Weight != 1 || b.upstreams[1].Weight != 1 {
		t.Fatalf("partial weights did not fall back to uniform: %+v", b.upstreams)
	}
}

func TestBalancerHealthCheckDialsHostFromProtocolURL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := New([]string{"httpws://" + ln.Addr().String() + "/ws?m=aes-256-cfb&k=x#3", "127.0.0.1:0"},
		Weight, false, false, time.Hour, time.Second)
	defer b.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("URL upstream received no initial health check: %v", err)
	}
	_ = conn.Close()
}
