package cmd

import "testing"

func TestP2PSessionRoleIsDeterministic(t *testing.T) {
	a := "203.0.113.10:10000"
	b := "203.0.113.20:20000"
	if p2pSessionRole(a, b) != "client" {
		t.Fatalf("lower address should choose smux client")
	}
	if p2pSessionRole(b, a) != "server" {
		t.Fatalf("higher address should choose smux server")
	}
}
