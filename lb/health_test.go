package lb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestParentProbeTransitions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	addrs := []string{"one.example.test:80", "two.example.test:80"}
	requests := map[string]chan chan bool{addrs[0]: make(chan chan bool), addrs[1]: make(chan chan bool)}
	jumper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queue := requests[r.Host]
		if r.Method != http.MethodConnect || queue == nil {
			http.Error(w, "unexpected CONNECT", http.StatusBadRequest)
			return
		}
		reply := make(chan bool, 1)
		select {
		case queue <- reply:
		case <-r.Context().Done():
			return
		case <-ctx.Done():
			return
		}
		select {
		case success := <-reply:
			if success {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusBadGateway)
			}
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	defer jumper.Close()
	proxy, err := url.Parse(jumper.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := NewWithProbe(addrs, RoundRobin, false, false, time.Millisecond, 5*time.Second, ProbeRoute{Jumper: proxy})
	defer func() {
		cancel()
		b.Close()
	}()
	next := func(addr string) chan bool {
		t.Helper()
		select {
		case reply := <-requests[addr]:
			return reply
		case <-ctx.Done():
			t.Fatalf("missing health check for %s: %v", addr, ctx.Err())
			return nil
		}
	}
	first, second := next(addrs[0]), next(addrs[1])
	for range 3 {
		if got := b.Select("", ""); got != b.upstreams[0] || got.IsAlive() {
			t.Fatal("a parent without a probe result was treated as confirmed or the first parent was skipped")
		}
	}
	for range 2 {
		second <- true
		second = next(addrs[1])
	}
	if got := b.Select("", ""); got != b.upstreams[1] || !got.IsAlive() {
		t.Fatal("the confirmed parent did not take precedence over the untested parent")
	}
	for i, step := range []struct{ success, alive bool }{
		{true, false}, {false, false}, {true, true},
		{false, true}, {false, true}, {false, false},
		{true, false}, {false, false}, {true, false}, {true, true},
	} {
		first <- step.success
		first = next(addrs[0])
		if got := b.upstreams[0].IsAlive(); got != step.alive {
			t.Fatalf("probe %d success=%t: alive=%t, want %t", i+1, step.success, got, step.alive)
		}
		if !step.alive && b.Select("", "") != b.upstreams[1] {
			t.Fatal("selected an unconfirmed parent while a healthy parent was available")
		}
	}
}

func TestRoundRobinAfterParentRecovery(t *testing.T) {
	b := New([]string{"127.0.0.1:1", "127.0.0.1:2", "127.0.0.1:3", "127.0.0.1:4"},
		RoundRobin, false, false, time.Hour, time.Second)
	b.Close()
	for _, up := range b.upstreams {
		up.SetAlive(true)
	}
	for i, step := range []struct {
		change int
		alive  bool
		want   int
	}{
		{-1, false, 1}, {2, false, 3}, {2, true, 0}, {-1, false, 1}, {-1, false, 2},
	} {
		if step.change >= 0 {
			b.upstreams[step.change].SetAlive(step.alive)
		}
		if got := b.Select("", ""); got != b.upstreams[step.want] {
			t.Fatalf("request %d selected %s, want %s", i+1, got.Addr, b.upstreams[step.want].Addr)
		}
	}
}

func TestOnlyHAFailoverBeforeStandbyConfirmed(t *testing.T) {
	primary, standby := &Upstream{Addr: "primary"}, &Upstream{Addr: "standby"}
	b := &Balancer{upstreams: []*Upstream{primary, standby}, method: RoundRobin, onlyHA: true}
	primary.Observe(time.Millisecond, true)
	if got := b.Select("", ""); got != primary {
		t.Fatalf("initial selection = %v, want healthy primary", got)
	}
	primary.Observe(0, false)
	if got := b.Select("", ""); got != standby {
		t.Fatalf("after primary failure selected %v, want unconfirmed standby", got)
	}
	standby.Observe(time.Millisecond, true)
	primary.Observe(time.Millisecond, true)
	if got := b.Select("", ""); got != standby {
		t.Fatalf("after primary recovery selected %v, want the working standby", got)
	}
}
