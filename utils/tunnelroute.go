package utils

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const DefaultTunnelKey = "default"

// TunnelBridgeAddress expands the :port shorthand for bridge and target dialers.
// Listener addresses keep their wildcard host.
func TunnelBridgeAddress(address string) string {
	if host, port, err := net.SplitHostPort(address); err == nil && host == "" && port != "" {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return address
}

type TunnelRoute struct {
	Protocol   string
	ListenAddr string
	TargetAddr string
	ClientKey  string
	UDP        bool
	P2P        bool
}

func ParseTunnelRoute(raw, defaultKey string, defaultUDP bool) (TunnelRoute, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return TunnelRoute{}, fmt.Errorf("empty tunnel route")
	}

	proto := "tcp"
	if defaultUDP {
		proto = "udp"
	}
	if before, after, ok := strings.Cut(raw, "://"); ok {
		proto = strings.ToLower(strings.TrimSpace(before))
		raw = after
	}

	route := TunnelRoute{Protocol: proto}
	switch proto {
	case "tcp":
	case "udp":
		route.UDP = true
	case "ptcp":
		route.P2P = true
	case "pudp":
		route.UDP = true
		route.P2P = true
	default:
		return TunnelRoute{}, fmt.Errorf("unsupported tunnel route protocol %q", proto)
	}

	listenRaw, targetRaw, ok := strings.Cut(raw, "@")
	if !ok {
		return TunnelRoute{}, fmt.Errorf("invalid tunnel route %q: expected listen@target", raw)
	}

	listenAddr, err := normalizeTunnelAddr(listenRaw, "0.0.0.0")
	if err != nil {
		return TunnelRoute{}, fmt.Errorf("invalid listen address: %w", err)
	}
	key, targetRaw, err := splitTunnelTargetKey(targetRaw, defaultKey)
	if err != nil {
		return TunnelRoute{}, err
	}
	if len(key) > 4096 {
		return TunnelRoute{}, fmt.Errorf("tunnel client key exceeds 4096 bytes")
	}
	targetAddr, err := normalizeTunnelAddr(targetRaw, "127.0.0.1")
	if err != nil {
		return TunnelRoute{}, fmt.Errorf("invalid target address: %w", err)
	}

	route.ListenAddr = listenAddr
	route.TargetAddr = targetAddr
	route.ClientKey = key
	return route, nil
}

func splitTunnelTargetKey(raw, defaultKey string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	key := strings.TrimSpace(defaultKey)
	if key == "" {
		key = DefaultTunnelKey
	}
	if len(key) > 4096 {
		return "", "", fmt.Errorf("tunnel client key exceeds 4096 bytes")
	}
	if !strings.HasPrefix(raw, "[") {
		return key, raw, nil
	}
	end := strings.Index(raw, "]")
	if end < 0 {
		return "", "", fmt.Errorf("invalid tunnel route target %q: missing closing ]", raw)
	}
	if address, err := netip.ParseAddr(raw[1:end]); err == nil && address.Is6() {
		return key, raw, nil
	}
	key = strings.TrimSpace(raw[1:end])
	if key == "" {
		key = DefaultTunnelKey
	}
	return key, strings.TrimSpace(raw[end+1:]), nil
}

func normalizeTunnelAddr(raw, defaultHost string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty address")
	}
	if !strings.Contains(raw, ":") {
		raw = net.JoinHostPort(defaultHost, raw)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	port = strings.TrimSpace(port)
	if port == "" {
		return "", fmt.Errorf("missing port")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", fmt.Errorf("invalid port %q", port)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		host = defaultHost
	}
	return net.JoinHostPort(host, port), nil
}
