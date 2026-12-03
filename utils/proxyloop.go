package utils

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ProxyLoopGuard checks TCP destinations against the accepting socket and the
// machine's addresses, including public IPs that a NAT maps to the listener.
type ProxyLoopGuard struct {
	public     []netip.Addr
	interfaces *BindSelector
	resolver   *DNSResolver
	timeout    time.Duration
}

func NewProxyLoopGuard(public []string, interfaces *BindSelector, resolver *DNSResolver, timeout time.Duration) *ProxyLoopGuard {
	if interfaces == nil {
		interfaces = NewBindSelector(false, nil, 0)
	}
	if timeout <= 0 || timeout > 5*time.Second {
		timeout = 5 * time.Second
	}
	g := &ProxyLoopGuard{interfaces: interfaces, resolver: resolver, timeout: timeout}
	for _, raw := range public {
		for _, field := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || unicode.IsSpace(r)
		}) {
			if inner, bracket := strings.CutPrefix(field, "["); bracket && strings.HasSuffix(inner, "]") {
				field = strings.TrimSuffix(inner, "]")
			}
			if ip, err := netip.ParseAddr(field); err == nil {
				g.public = append(g.public, ip.Unmap())
			}
		}
	}
	return g
}

func (g *ProxyLoopGuard) Matches(ctx context.Context, listener, target string) bool {
	if g == nil {
		return false
	}
	local, err := netip.ParseAddrPort(listener)
	if err != nil || local.Port() == 0 {
		return false
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || uint16(number) != local.Port() {
		return false
	}

	var destinations []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		destinations = []netip.Addr{ip}
	} else {
		// Only resolve names on the listener port. A parent may be the only
		// resolver for a name, so an unsuccessful lookup is not a loop.
		if g.resolver == nil {
			ctx, cancel := context.WithTimeout(ctx, g.timeout)
			defer cancel()
			destinations, _ = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		} else {
			answers, _ := g.resolver.resolve(ctx, host, g.timeout)
			for _, answer := range answers {
				if ip, ok := netip.AddrFromSlice(answer); ok {
					destinations = append(destinations, ip)
				}
			}
		}
	}
	if len(destinations) == 0 {
		return false
	}
	for _, dst := range destinations {
		dst = dst.Unmap()
		if dst.IsUnspecified() || dst == local.Addr().Unmap() || slices.Contains(g.public, dst) {
			return true
		}
	}
	// Reuse the service's bind-refresh snapshot, including IPv6 scope names.
	addresses, _ := g.interfaces.interfaceAddresses()
	for _, addr := range addresses {
		ip, ok := netip.AddrFromSlice(addr.ip)
		if !ok {
			continue
		}
		for _, dst := range destinations {
			dst = dst.Unmap()
			if dst.WithZone("") == ip.Unmap() && (dst.Zone() == "" || dst.Zone() == addr.interfaceName) {
				return true
			}
		}
	}
	return false
}

// Check the connected peer as well as the request name. A system fallback
// or a DNS change can select a different address after the initial check.
func (g *ProxyLoopGuard) DialDirectTCP(ctx context.Context, resolver *DNSResolver, listener, target, localIP string, timeout time.Duration) (net.Conn, error) {
	return g.DialDirectTCPWithAliasCallback(ctx, resolver, listener, target, localIP, timeout, nil)
}

// DialDirectTCPWithAliasCallback retains the connected-peer loop check after
// the resolver has invoked the caller's optional alias-fallback notification.
func (g *ProxyLoopGuard) DialDirectTCPWithAliasCallback(ctx context.Context, resolver *DNSResolver, listener, target, localIP string, timeout time.Duration, beforeAliasFallback func() error) (net.Conn, error) {
	c, err := resolver.DialDirectTCPWithAliasCallback(ctx, target, localIP, timeout, beforeAliasFallback)
	if err != nil {
		return nil, err
	}
	if g.Matches(ctx, listener, c.RemoteAddr().String()) {
		_ = c.Close()
		return nil, fmt.Errorf("refusing proxy loop to %s", target)
	}
	return c, nil
}
