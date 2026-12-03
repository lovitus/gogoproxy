package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

type systemResolvers struct {
	mu      sync.Mutex
	expires time.Time
	groups  []darwinResolver
}

type darwinResolver struct {
	domain string
	order  uint32
	port   uint16
	zone   string
	ips    []netip.Addr
}

func (s *systemResolvers) servers(ctx context.Context, name string) ([]netip.AddrPort, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !time.Now().Before(s.expires) {
		// scutil reads SystemConfiguration's active resolver snapshot, including
		// supplemental VPN domains and the custom ports in /etc/resolver.
		cmd := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns")
		cmd.Env = []string{"LC_ALL=C"}
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("read macOS DNS configuration: %w", err)
		}
		groups, err := parseDarwinResolvers(string(out))
		if err != nil {
			return nil, err
		}
		s.groups, s.expires = groups, time.Now().Add(5*time.Second)
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	var servers []netip.AddrPort
	match := -1
	for _, group := range s.groups {
		if group.domain != "" && !mdns.IsSubDomain(group.domain, name) {
			continue
		}
		// A private or multicast-only suffix takes precedence even when it
		// has no unicast nameserver. Never fall back to a shorter suffix.
		if match >= 0 && len(group.domain) < match {
			break
		}
		match = len(group.domain)
		for _, ip := range group.ips {
			if ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
				ip = ip.WithZone(group.zone)
			}
			addr := netip.AddrPortFrom(ip, group.port)
			if !slices.Contains(servers, addr) {
				servers = append(servers, addr)
			}
		}
	}
	return servers, nil
}

func parseDarwinResolvers(text string) ([]darwinResolver, error) {
	var groups []darwinResolver
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		// Our sockets have neither a service identifier nor an interface
		// scope. Only the first (unscoped) configuration applies to them.
		if strings.HasPrefix(line, "DNS configuration (") {
			break
		}
		if strings.HasPrefix(line, "resolver #") {
			groups = append(groups, darwinResolver{port: 53})
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok || len(groups) == 0 {
			continue
		}
		group := &groups[len(groups)-1]
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch {
		case key == "domain":
			group.domain = strings.TrimSuffix(strings.ToLower(val), ".")
		case key == "order":
			n, err := strconv.ParseUint(val, 10, 32)
			if err != nil {
				return nil, errors.New("invalid macOS DNS resolver order")
			}
			group.order = uint32(n)
		case key == "port":
			n, err := strconv.ParseUint(val, 10, 16)
			if err != nil || n == 0 {
				return nil, errors.New("invalid macOS DNS resolver port")
			}
			group.port = uint16(n)
		case key == "if_index":
			if fields := strings.Fields(val); len(fields) > 0 {
				group.zone = fields[0]
				if len(fields) > 1 && fields[1] != "(?)" {
					group.zone = strings.Trim(fields[1], "()")
				}
			}
		case strings.HasPrefix(key, "nameserver["):
			ip, err := netip.ParseAddr(val)
			if err != nil {
				return nil, errors.New("invalid macOS DNS nameserver address")
			}
			if !ip.IsUnspecified() {
				group.ips = append(group.ips, ip.Unmap())
			}
		}
	}
	if len(groups) == 0 {
		return nil, errors.New("macOS reported no DNS resolver configuration")
	}
	slices.SortStableFunc(groups, func(a, b darwinResolver) int {
		if len(a.domain) != len(b.domain) {
			return cmp.Compare(len(b.domain), len(a.domain))
		}
		return cmp.Compare(a.order, b.order)
	})
	return groups, nil
}
