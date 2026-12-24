package utils

import (
	"fmt"
	"net"
	"strings"
	"unicode"
)

const maxHostsSpecSize = 16 << 20

// Hosts holds static hostname-to-IP overrides parsed from --hosts.
type Hosts struct {
	entries map[string][]net.IP
}

// ParseHosts parses a --hosts specification in any of these formats:
//   - empty string -> (nil, nil)
//   - inline v15.2 format: "1.1.1.1@a.com,2.2.2.2@b.com"
//   - "file://<path>" -> hosts file
//   - "base64://<data>" -> base64-encoded hosts content
//   - "str://<content>" -> comma- or newline-separated inline content
//   - plain file path -> hosts file ("ip host1 host2" or "ip@host")
func ParseHosts(spec string) (*Hosts, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var content string
	switch {
	case strings.HasPrefix(spec, "file://"):
		path := strings.TrimPrefix(spec, "file://")
		if path == "" {
			return nil, fmt.Errorf("hosts: empty file path")
		}
		data, err := ReadFileLimit(path, maxHostsSpecSize)
		if err != nil {
			return nil, fmt.Errorf("hosts: %w", err)
		}
		content = string(data)
	case strings.HasPrefix(spec, "base64://"):
		data, _, err := DecodeBase64Value(spec)
		if err != nil {
			return nil, fmt.Errorf("hosts: %w", err)
		}
		content = string(data)
	case strings.HasPrefix(spec, "str://"):
		content = strings.ReplaceAll(strings.TrimPrefix(spec, "str://"), ",", "\n")
	case looksLikeInlineHosts(spec):
		content = strings.ReplaceAll(spec, ",", "\n")
	default:
		data, err := ReadFileLimit(spec, maxHostsSpecSize)
		if err != nil {
			return nil, fmt.Errorf("hosts: %w", err)
		}
		content = string(data)
	}
	return parseHostsContent(content)
}

func looksLikeInlineHosts(spec string) bool {
	if !strings.Contains(spec, "@") {
		return false
	}
	saw := false
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		ipText, host, ok := strings.Cut(token, "@")
		if !ok {
			return false
		}
		if net.ParseIP(strings.Trim(strings.TrimSpace(ipText), "[]")) == nil || strings.TrimSpace(host) == "" {
			return false
		}
		saw = true
	}
	return saw
}

func parseHostsContent(content string) (*Hosts, error) {
	h := &Hosts{entries: make(map[string][]net.IP)}
	for i, rawLine := range strings.Split(content, "\n") {
		line := rawLine
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		firstEnd := strings.IndexFunc(line, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		firstToken := line
		if firstEnd >= 0 {
			firstToken = line[:firstEnd]
		}
		if strings.Contains(firstToken, "@") {
			tokens := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
			for _, tok := range tokens {
				ipText, hostText, ok := strings.Cut(tok, "@")
				if !ok {
					return nil, fmt.Errorf("hosts line %d: invalid entry %q", i+1, tok)
				}
				ip := parseHostIP(ipText)
				if ip == nil {
					return nil, fmt.Errorf("hosts line %d: invalid IP %q", i+1, ipText)
				}
				host := normalizeHostOverrideName(hostText)
				if host == "" {
					return nil, fmt.Errorf("hosts line %d: empty hostname in %q", i+1, tok)
				}
				h.add(host, ip)
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("hosts line %d: expected IP and at least one hostname", i+1)
		}
		ip := parseHostIP(fields[0])
		if ip == nil {
			return nil, fmt.Errorf("hosts line %d: invalid IP %q", i+1, fields[0])
		}
		for _, field := range fields[1:] {
			host := normalizeHostOverrideName(field)
			if host == "" {
				return nil, fmt.Errorf("hosts line %d: empty hostname", i+1)
			}
			h.add(host, ip)
		}
	}
	if len(h.entries) == 0 {
		return nil, nil
	}
	return h, nil
}

func (h *Hosts) add(host string, ip net.IP) {
	for _, existing := range h.entries[host] {
		if existing.Equal(ip) {
			return
		}
	}
	h.entries[host] = append(h.entries[host], ip)
}

func parseHostIP(raw string) net.IP {
	raw = strings.Trim(strings.TrimSpace(raw), "[]")
	ip := net.ParseIP(raw)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...)
	}
	return append(net.IP(nil), ip.To16()...)
}

func normalizeHostOverrideName(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, "/\\@?# \t\r\n") {
		return ""
	}
	return host
}

// Lookup returns a copy of any configured override IP addresses for host.
func (h *Hosts) Lookup(host string) ([]net.IP, bool) {
	if h == nil {
		return nil, false
	}
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	key := normalizeHostOverrideName(host)
	if key == "" {
		return nil, false
	}
	ips := h.entries[key]
	if len(ips) == 0 {
		return nil, false
	}
	return cloneIPs(ips), true
}
