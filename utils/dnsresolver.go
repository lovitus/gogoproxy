package utils

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

const (
	maxDNSCacheEntries = 4096
	dnsQueryTimeout    = 3 * time.Second
)

var (
	errDNSNoRecords     = errors.New("no address records")
	errDNSAliasOnly     = fmt.Errorf("CNAME chain without an address: %w", errDNSNoRecords)
	errDNSCompleteAlias = errors.New("both DNS families answered without an address, including CNAME")

	// ErrUnresolvedDNSAlias identifies a configured alias with no address
	// whose original name was also missing on the system dial.
	ErrUnresolvedDNSAlias = errors.New("DNS alias unresolved by configured and system resolvers")
)

type DNSResolver struct {
	servers       []string
	ttl           time.Duration
	interfaceName string
	hosts         *Hosts
	nextServer    atomic.Uint64
	mu            sync.Mutex
	cache         map[string]dnsCacheEntry
}

type dnsCacheEntry struct {
	ips    []net.IP
	expire time.Time
}

func NewDNSResolver(servers []string, ttl time.Duration) *DNSResolver {
	return NewDNSResolverInterface(servers, ttl, "")
}

func NewProxyDNSResolver(servers []string, ttl time.Duration, interfaceName string) (*DNSResolver, error) {
	return NewProxyDNSResolverWithHosts(servers, ttl, interfaceName, "")
}

func NewProxyDNSResolverWithHosts(servers []string, ttl time.Duration, interfaceName, hostsSpec string) (*DNSResolver, error) {
	r := NewDNSResolverInterface(servers, ttl, interfaceName)
	if r == nil && strings.TrimSpace(interfaceName) != "" {
		return nil, errors.New("--dns-address is required by --dns-interface")
	}
	hosts, err := ParseHosts(hostsSpec)
	if err != nil {
		return nil, err
	}
	if hosts != nil {
		if r == nil {
			r = &DNSResolver{cache: make(map[string]dnsCacheEntry)}
		}
		r.hosts = hosts
	}
	return r, nil
}

func NewDNSResolverInterface(servers []string, ttl time.Duration, interfaceName string) *DNSResolver {
	var clean []string
	for _, server := range servers {
		for _, part := range strings.Split(server, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if normalized, ok := normalizeDNSServer(part); ok {
				part = normalized
			}
			clean = append(clean, part)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	return &DNSResolver{servers: clean, ttl: ttl, interfaceName: strings.TrimSpace(interfaceName), cache: make(map[string]dnsCacheEntry)}
}

func (r *DNSResolver) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	return r.resolve(ctx, host, dnsQueryTimeout)
}

func (r *DNSResolver) resolve(ctx context.Context, host string, timeout time.Duration) ([]net.IP, error) {
	if r == nil {
		return nil, fmt.Errorf("nil resolver")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if r.hosts != nil {
		if ips, ok := r.hosts.Lookup(host); ok {
			return ips, nil
		}
	}
	key, err := normalizeDNSName(host)
	if err != nil {
		return nil, err
	}
	if len(r.servers) == 0 {
		if timeout <= 0 || timeout > dnsQueryTimeout {
			timeout = dnsQueryTimeout
		}
		lookupCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, key)
		if err != nil {
			return nil, err
		}
		ips := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			if a.IP != nil {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %s: %w", host, errDNSNoRecords)
		}
		return ips, nil
	}
	r.mu.Lock()
	previous := r.cache[key]
	r.mu.Unlock()
	if time.Now().Before(previous.expire) {
		return previous.result(key)
	}
	if timeout <= 0 || timeout > dnsQueryTimeout {
		timeout = dnsQueryTimeout
	}
	var answers [2][]net.IP
	var causes [2]error
	var queries sync.WaitGroup
	for i, typ := range [...]uint16{dns.TypeA, dns.TypeAAAA} {
		queries.Go(func() {
			index := (r.nextServer.Add(1) - 1) % uint64(len(r.servers))
			answers[i], causes[i] = queryDNSAddresses(ctx, key, typ, r.servers[index], r.interfaceName, timeout)
		})
	}
	queries.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Keep IPv4 first for existing callers regardless of reply order.
	ips := append(answers[0], answers[1]...)
	now := time.Now()
	current, known := r.cache[key]
	// Keep a concurrent refresh unless it was empty and this lookup found addresses.
	if now.Before(current.expire) && (len(current.ips) != 0 || len(ips) == 0) {
		return current.result(key)
	}
	if len(ips) == 0 {
		err = fmt.Errorf("resolve %s: %w", host, errors.Join(causes[:]...))
		if errors.Is(err, errDNSAliasOnly) && errors.Is(causes[0], errDNSNoRecords) && errors.Is(causes[1], errDNSNoRecords) {
			err = errors.Join(err, errDNSCompleteAlias)
		}
		// Only a matching NOERROR can renew the expired entry this lookup saw.
		// A cold or evicted name has no positive history to renew.
		if !known || !current.expire.Equal(previous.expire) || !errors.Is(err, errDNSNoRecords) {
			return nil, err
		}
	}
	if r.ttl > 0 {
		r.setCachedLocked(key, ips, now)
	}
	return ips, err
}

func (r *DNSResolver) ResolveAddr(ctx context.Context, addr string) (string, error) {
	return r.ResolveAddrFrom(ctx, addr, "")
}

// DialDirectTCP uses custom DNS for a proxy's final destination. If that
// lookup supplies no usable address, v15.2 dials the original authority.
func (r *DNSResolver) DialDirectTCP(ctx context.Context, target, localIP string, timeout time.Duration) (net.Conn, error) {
	return r.DialDirectTCPWithAliasCallback(ctx, target, localIP, timeout, nil)
}

// DialDirectTCPWithAliasCallback invokes beforeAliasFallback before the system
// dial only when both DNS families answered without addresses and at least
// one supplied a CNAME. A callback error prevents that dial.
func (r *DNSResolver) DialDirectTCPWithAliasCallback(ctx context.Context, target, localIP string, timeout time.Duration, beforeAliasFallback func() error) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	addr, lookupErr := r.ResolveAddrFromTimeout(ctx, target, localIP, timeout)
	if lookupErr == nil {
		return DialTCPFrom(ctx, addr, localIP, timeout)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := SourceIP(localIP); err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return nil, lookupErr
	}
	if _, err := normalizeDNSName(host); err != nil {
		return nil, lookupErr
	}
	if beforeAliasFallback != nil && errors.Is(lookupErr, errDNSCompleteAlias) {
		if err := beforeAliasFallback(); err != nil {
			return nil, err
		}
	}
	conn, err := DialTCPFrom(ctx, target, localIP, timeout)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.Is(lookupErr, errDNSAliasOnly) && errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, errors.Join(ErrUnresolvedDNSAlias, lookupErr, err)
		}
		return nil, errors.Join(lookupErr, err)
	}
	return conn, nil
}

// ResolveAddrFrom restricts custom DNS answers to the configured source
// family. Without a custom resolver the net.Dialer selects its own address.
func (r *DNSResolver) ResolveAddrFrom(ctx context.Context, addr, localIP string) (string, error) {
	return r.ResolveAddrFromTimeout(ctx, addr, localIP, dnsQueryTimeout)
}

// ResolveAddrFromTimeout bounds each DNS exchange. If only one family times out,
// the other family's answer remains usable while the caller's context is live.
func (r *DNSResolver) ResolveAddrFromTimeout(ctx context.Context, addr, localIP string, timeout time.Duration) (string, error) {
	if r == nil {
		return addr, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if len(r.servers) == 0 {
		if r.hosts == nil {
			return addr, nil
		}
		if _, ok := r.hosts.Lookup(host); !ok {
			return addr, nil
		}
	}
	var source netip.Addr
	if localIP != "" {
		source, err = netip.ParseAddr(localIP)
		if err != nil {
			return "", fmt.Errorf("invalid source IP: %w", err)
		}
	}
	ip, err := r.resolveIPForSource(ctx, host, source, timeout)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// ResolveUDPAddr picks a destination of the same family as an explicit source.
func (r *DNSResolver) ResolveUDPAddr(ctx context.Context, address string, source netip.Addr) (netip.AddrPort, error) {
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", service)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if host == "" || port == 0 {
		return netip.AddrPort{}, fmt.Errorf("UDP destination requires a host and nonzero port")
	}
	ip, err := r.resolveIPForSource(ctx, host, source, dnsQueryTimeout)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, uint16(port)), nil
}

func (r *DNSResolver) resolveIPForSource(ctx context.Context, host string, source netip.Addr, timeout time.Duration) (netip.Addr, error) {
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if r != nil && r.hosts != nil {
		if answers, ok := r.hosts.Lookup(host); ok {
			for _, answer := range answers {
				if ip, ok := netip.AddrFromSlice(answer); ok {
					ips = append(ips, ip.Unmap())
				}
			}
			if !source.IsValid() && slices.ContainsFunc(ips, netip.Addr.Is4) {
				ips = slices.DeleteFunc(ips, netip.Addr.Is6)
			}
		}
	}
	if len(ips) == 0 {
		if r == nil || len(r.servers) == 0 {
			var err error
			ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return netip.Addr{}, err
			}
		} else {
			answers, err := r.resolve(ctx, host, timeout)
			if err != nil {
				return netip.Addr{}, err
			}
			for _, answer := range answers {
				if ip, ok := netip.AddrFromSlice(answer); ok {
					ips = append(ips, ip.Unmap())
				}
			}
			if !source.IsValid() && slices.ContainsFunc(ips, netip.Addr.Is4) {
				ips = slices.DeleteFunc(ips, netip.Addr.Is6)
			}
			rand.Shuffle(len(ips), func(i, j int) { ips[i], ips[j] = ips[j], ips[i] })
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !source.IsValid() || source.Unmap().Is4() == ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("destination %s has no address matching source %s", host, source)
}

func (entry dnsCacheEntry) result(host string) ([]net.IP, error) {
	if len(entry.ips) == 0 {
		return nil, fmt.Errorf("resolve %s: %w", host, errDNSNoRecords)
	}
	return cloneIPs(entry.ips), nil
}

func (r *DNSResolver) setCachedLocked(key string, ips []net.IP, now time.Time) {
	if _, known := r.cache[key]; !known && len(r.cache) >= maxDNSCacheEntries {
		var victim string
		for name, entry := range r.cache {
			victim = name
			if !now.Before(entry.expire) {
				break
			}
		}
		delete(r.cache, victim)
	}
	r.cache[key] = dnsCacheEntry{ips: cloneIPs(ips), expire: now.Add(r.ttl)}
}

func cloneIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

func queryDNSAddresses(ctx context.Context, host string, typ uint16, server, interfaceName string, timeout time.Duration) ([]net.IP, error) {
	var request dns.Msg
	request.SetQuestion(dns.Fqdn(host), typ)
	wire, err := request.Pack()
	if err != nil {
		return nil, err
	}
	reply, err := exchangeProxyDNS(ctx, wire, server, timeout, interfaceName)
	if err != nil {
		return nil, fmt.Errorf("%s at %s: %w", dns.Type(typ), server, err)
	}
	var msg dns.Msg
	if err := msg.Unpack(reply); err != nil {
		return nil, err
	}
	if msg.Truncated || msg.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s at %s: rcode=%d, truncated=%t", dns.Type(typ), server, msg.Rcode, msg.Truncated)
	}
	ips, err := dnsAnswerIPs(&msg, request.Question[0])
	if err != nil {
		return nil, fmt.Errorf("%s at %s: %w", dns.Type(typ), server, err)
	}
	return ips, nil
}

func normalizeDNSName(host string) (string, error) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if host == "" {
		return "", fmt.Errorf("empty DNS name")
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("invalid DNS name %q: %w", host, err)
	}
	if len(ascii) > 253 {
		return "", fmt.Errorf("DNS name exceeds 253 bytes")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid DNS label length in %q", host)
		}
	}
	return strings.ToLower(ascii), nil
}

func validDNSPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func normalizeDNSServer(server string) (string, bool) {
	if host, port, ok := strings.Cut(server, "#"); ok {
		if host == "" || !validDNSPort(port) {
			return "", false
		}
		server = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	if host, port, err := net.SplitHostPort(server); err == nil {
		if host == "" || !validDNSPort(port) {
			return "", false
		}
		return net.JoinHostPort(host, port), true
	}
	trimmed := strings.Trim(server, "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), true
	}
	if strings.Contains(server, ":") {
		return "", false
	}
	host, err := normalizeDNSName(server)
	if err != nil {
		return "", false
	}
	return net.JoinHostPort(host, "53"), true
}

func dnsAnswerIPs(msg *dns.Msg, q dns.Question) ([]net.IP, error) {
	name := strings.ToLower(q.Name)
	aliases := make(map[string]string)
	for _, rr := range msg.Answer {
		if alias, ok := rr.(*dns.CNAME); ok && alias.Hdr.Class == q.Qclass {
			aliases[strings.ToLower(alias.Hdr.Name)] = strings.ToLower(alias.Target)
		}
	}
	for hops := 0; aliases[name] != ""; hops++ {
		if hops >= len(aliases) {
			return nil, errDNSNoRecords
		}
		name = aliases[name]
	}
	var ips []net.IP
	for _, rr := range msg.Answer {
		h := rr.Header()
		if h.Rrtype != q.Qtype || h.Class != q.Qclass || !strings.EqualFold(h.Name, name) {
			continue
		}
		switch addr := rr.(type) {
		case *dns.A:
			if ip := addr.A.To4(); ip != nil {
				ips = append(ips, ip)
			}
		case *dns.AAAA:
			if len(addr.AAAA) == net.IPv6len {
				ips = append(ips, addr.AAAA)
			}
		}
	}
	if len(ips) != 0 {
		return ips, nil
	}
	if !strings.EqualFold(name, q.Name) {
		return nil, errDNSAliasOnly
	}
	return nil, errDNSNoRecords
}
