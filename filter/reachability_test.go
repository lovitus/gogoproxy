package filter

import (
	"testing"
	"time"
)

func TestReachabilityDoesNotTrustExpiredObservation(t *testing.T) {
	r := NewReachability(time.Hour, time.Second)
	const target = "example.test:443"
	if got := r.Decide(target, ""); got != DecisionProxy {
		t.Fatalf("first decision = %v, want proxy", got)
	}

	entry, ok := r.hosts.Load(routeKey{host: "example.test"})
	if !ok {
		t.Fatal("reachability did not register the target")
	}
	entry.mu.Lock()
	entry.checked = time.Now().Add(-observationLifetime - time.Second)
	entry.success = 5
	entry.failure = 0
	entry.mu.Unlock()

	if got := r.Decide(target, ""); got != DecisionProxy {
		t.Fatalf("expired successful observation = %v, want proxy", got)
	}
}
