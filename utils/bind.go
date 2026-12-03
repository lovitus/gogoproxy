package utils

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SourceIP leaves source selection to the OS only when no IP was requested.
func SourceIP(source string) (netip.Addr, error) {
	if source == "" {
		return netip.Addr{}, nil
	}
	ip, err := netip.ParseAddr(source)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid source IP: %w", err)
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, errors.New("source IP must be a unicast address")
	}
	return ip, nil
}

func DialTCPFrom(ctx context.Context, target, source string, timeout time.Duration) (net.Conn, error) {
	ip, err := SourceIP(source)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	if ip.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
	}
	return d.DialContext(ctx, "tcp", target)
}

// DialUDPFrom binds the source requested by policy before sending a datagram.
func DialUDPFrom(ctx context.Context, target, source string, timeout time.Duration) (net.Conn, error) {
	ip, err := SourceIP(source)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	if ip.IsValid() {
		d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
	}
	return d.DialContext(ctx, "udp", target)
}

type bindAddress struct {
	interfaceName string
	label         string
	ip            net.IP
}

// BindSelector caches interface addresses for the documented bind-refresh
// interval while choosing a fresh random matching IP for every connection.
type BindSelector struct {
	bindListen bool
	rules      []bindRule
	configErr  error
	refresh    time.Duration

	mu             sync.Mutex
	addresses      []bindAddress
	addressErr     error
	addressesUntil time.Time
	listAddresses  func() ([]bindAddress, error)
}

type bindRule struct {
	selector, port string
}

func NewBindSelector(bindListen bool, rules []string, refresh time.Duration) *BindSelector {
	if refresh <= 0 {
		refresh = 5 * time.Second
	}
	s := &BindSelector{
		bindListen:    bindListen,
		refresh:       refresh,
		listAddresses: snapshotInterfaceAddresses,
	}
	for i, raw := range rules {
		selector, port, ok := parseBindRule(raw)
		if !ok {
			if s.configErr == nil {
				s.configErr = fmt.Errorf("invalid --bind-ip rule %d: expected selector:port", i+1)
			}
			continue
		}
		s.rules = append(s.rules, bindRule{selector, port})
	}
	return s
}

// Validate reports malformed binding rules before a service starts listening.
func (s *BindSelector) Validate() error { return s.configErr }

func (s *BindSelector) Select(listenerAddr string) string {
	ip, _ := s.selectIP(listenerAddr, "", false)
	return ip
}

// SelectForDial requires an available source when the listening port has an
// explicit bind rule. An empty IP with no error allows the system route.
func (s *BindSelector) SelectForDial(listenerAddr string) (string, error) {
	return s.selectIP(listenerAddr, "", true)
}

// SelectForPeer chooses an explicit source for the socket that will actually
// be opened. A proxy hop can have a different family from the final target.
func (s *BindSelector) SelectForPeer(listenerAddr, peerAddr string) (string, error) {
	return s.selectIP(listenerAddr, peerAddr, true)
}

func (s *BindSelector) selectIP(listenerAddr, peerAddr string, requireMatch bool) (string, error) {
	if s == nil {
		return "", nil
	}
	if requireMatch && s.configErr != nil {
		return "", s.configErr
	}
	if len(s.rules) == 0 && !s.bindListen {
		return "", nil
	}
	host, port, err := net.SplitHostPort(listenerAddr)
	if err != nil {
		host = listenerAddr
	}
	listenerIP, _ := netip.ParseAddr(host)
	listenerIP = listenerIP.Unmap()
	var peerIP netip.Addr
	var addresses []bindAddress
	var addressErr error
	matchedPort := false
	for _, rule := range s.rules {
		if rule.port != "*" && rule.port != port {
			continue
		}
		if !matchedPort {
			peerIP = bindPeerIP(peerAddr)
			addresses, addressErr = s.interfaceAddresses()
			matchedPort = true
		}
		if ip := resolveBindSelectorFrom(rule.selector, listenerIP, peerIP, addresses); ip != "" {
			return ip, nil
		}
	}
	if requireMatch && matchedPort {
		return "", errors.Join(fmt.Errorf("no configured source address matches listener %s", listenerAddr), addressErr)
	}
	if !s.bindListen || !listenerIP.IsValid() || listenerIP.IsUnspecified() {
		return "", nil
	}
	return listenerIP.String(), nil
}

func bindPeerIP(peer string) netip.Addr {
	var host string
	if strings.Contains(peer, "://") {
		// A jumper URL can omit its port or carry a scoped IPv6 literal.
		if u, err := url.Parse(peer); err == nil {
			host = u.Hostname()
		}
	} else {
		authority, _, _ := strings.Cut(peer, "/") // A WS upstream can include a path.
		host, _, _ = net.SplitHostPort(authority)
	}
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}

func (s *BindSelector) interfaceAddresses() ([]bindAddress, error) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.addressesUntil) {
		s.addresses, s.addressErr = s.listAddresses()
		s.addressesUntil = now.Add(s.refresh)
	}
	// Each refresh replaces the snapshot. Readers only inspect its contents.
	return s.addresses, s.addressErr
}

// SelectBindIP returns the outbound local IP selected by --bind-listen/--bind-ip.
// Rules accept "selector:port" or "selector:*" and match against the accepted listener address.
// The selector can be an IP, interface name, wildcard pattern, or comma-separated fallback list.
func SelectBindIP(bindListen bool, bindRules []string, listenerAddr string) string {
	return NewBindSelector(bindListen, bindRules, 0).Select(listenerAddr)
}

func parseBindRule(rule string) (selector, port string, ok bool) {
	rule = strings.TrimSpace(rule)
	// Interface labels and bracketed addresses can both contain colons.
	end := strings.LastIndexByte(rule, ':')
	if end <= 0 {
		return "", "", false
	}
	host, p := rule[:end], rule[end+1:]
	if p != "*" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return "", "", false
		}
		p = strconv.FormatUint(n, 10)
	}
	return host, p, true
}

func resolveBindSelectorFrom(selector string, listener, peer netip.Addr, addresses []bindAddress) string {
	var preferred, other []netip.Addr
	seen := make(map[netip.Addr]bool)
	add := func(ip netip.Addr) {
		ip = ip.Unmap()
		if seen[ip] || peer.IsValid() && peer.Is4() != ip.Is4() {
			return
		}
		seen[ip] = true
		if peer.IsValid() || ip.Is6() == listener.Is6() {
			preferred = append(preferred, ip)
		} else {
			other = append(other, ip)
		}
	}
	for _, candidate := range strings.Split(selector, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if ip, err := netip.ParseAddr(strings.Trim(candidate, "[]")); err == nil {
			add(ip)
			continue
		}
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address.ip)
			if !ok || ip.Unmap().IsUnspecified() {
				continue
			}
			ip = ip.Unmap()
			if wildcardMatch(candidate, address.interfaceName) ||
				(address.label != "" && wildcardMatch(candidate, address.label)) ||
				wildcardMatch(candidate, ip.String()) {
				if ip.Is6() && ip.IsLinkLocalUnicast() {
					ip = ip.WithZone(address.interfaceName)
				}
				add(ip)
			}
		}
	}
	// For an unresolved peer, keep the listener-family preference when
	// possible, but honor an explicit pool containing only the other family.
	if len(preferred) == 0 {
		preferred = other
	}
	if len(preferred) == 0 {
		return ""
	}
	return preferred[rand.IntN(len(preferred))].String()
}

func ipFromAddr(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		ip, _, err := net.ParseCIDR(addr.String())
		if err != nil {
			return nil
		}
		return ip
	}
}

func wildcardMatch(pattern, value string) bool {
	pattern = strings.ToLower(pattern)
	value = strings.ToLower(value)
	p, v := 0, 0
	star, match := -1, 0
	for v < len(value) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == value[v]):
			p++
			v++
		case p < len(pattern) && pattern[p] == '*':
			star = p
			match = v
			p++
		case star != -1:
			p = star + 1
			match++
			v = match
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
