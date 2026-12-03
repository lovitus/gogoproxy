package utils

import "testing"

func TestParseTunnelRouteDefaults(t *testing.T) {
	route, err := ParseTunnelRoute(":8080@:80", "client-a", false)
	if err != nil {
		t.Fatalf("ParseTunnelRoute: %v", err)
	}
	if route.Protocol != "tcp" || route.UDP || route.P2P {
		t.Fatalf("unexpected protocol flags: %+v", route)
	}
	if route.ListenAddr != "0.0.0.0:8080" {
		t.Fatalf("listen addr = %q", route.ListenAddr)
	}
	if route.TargetAddr != "127.0.0.1:80" {
		t.Fatalf("target addr = %q", route.TargetAddr)
	}
	if route.ClientKey != "client-a" {
		t.Fatalf("client key = %q", route.ClientKey)
	}
}

func TestParseTunnelRouteDefaultUDP(t *testing.T) {
	route, err := ParseTunnelRoute(":5353@:53", "", true)
	if err != nil {
		t.Fatalf("ParseTunnelRoute: %v", err)
	}
	if route.Protocol != "udp" || !route.UDP || route.P2P {
		t.Fatalf("unexpected protocol flags: %+v", route)
	}
	if route.ClientKey != DefaultTunnelKey {
		t.Fatalf("client key = %q", route.ClientKey)
	}
}

func TestParseTunnelRouteProtocolAndClientKey(t *testing.T) {
	route, err := ParseTunnelRoute("pudp://127.0.0.1:10053@[client-b]:53", "client-a", false)
	if err != nil {
		t.Fatalf("ParseTunnelRoute: %v", err)
	}
	if route.Protocol != "pudp" || !route.UDP || !route.P2P {
		t.Fatalf("unexpected protocol flags: %+v", route)
	}
	if route.ListenAddr != "127.0.0.1:10053" {
		t.Fatalf("listen addr = %q", route.ListenAddr)
	}
	if route.TargetAddr != "127.0.0.1:53" {
		t.Fatalf("target addr = %q", route.TargetAddr)
	}
	if route.ClientKey != "client-b" {
		t.Fatalf("client key = %q", route.ClientKey)
	}
}

func TestParseTunnelRouteRejectsInvalidProtocol(t *testing.T) {
	if _, err := ParseTunnelRoute("icmp://:1@:1", "", false); err == nil {
		t.Fatal("expected invalid protocol error")
	}
}
