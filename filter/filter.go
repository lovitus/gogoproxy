// Package filter provides domain blacklist/whitelist and IP allow/deny lists.
package filter

import (
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"goproxy/utils"
)

const (
	maxFilterSpecSize = 16 << 20
	maxFilterLineSize = 1 << 20
)

// DomainFilter holds blocked and direct domain lists.
// Smart mode: if domain is in blocked → use upstream; if in direct → go direct.
// The service's configured mode handles unlisted domains.
type DomainFilter struct {
	mu      sync.RWMutex
	blocked []string
	direct  []string
	blockedInvalid bool
	directInvalid  bool
}

func NewDomainFilter(blockedFile, directFile string) *DomainFilter {
	f := &DomainFilter{}
	if blockedFile != "" {
		f.blocked, f.blockedInvalid = loadSpecState(blockedFile)
	}
	if directFile != "" {
		f.direct, f.directInvalid = loadSpecState(directFile)
	}
	return f
}

type Decision int

const (
	DecisionDirect  Decision = iota // connect directly
	DecisionProxy                   // use upstream proxy
	DecisionUnknown                 // no static routing rule
)

func (f *DomainFilter) Decide(host string) Decision {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.blockedInvalid || matchDomain(host, f.blocked) {
		return DecisionProxy
	}
	if f.directInvalid {
		return DecisionProxy
	}
	if matchDomain(host, f.direct) {
		return DecisionDirect
	}
	return DecisionUnknown
}

func UnlistedDecision(mode string) Decision {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "direct":
		return DecisionDirect
	case "intelligent":
		return DecisionUnknown
	default:
		return DecisionProxy
	}
}

// matchDomain returns true if host matches any domain in list using right-suffix matching.
// e.g. "baidu.com" matches "www.baidu.com", "a.b.baidu.com", "baidu.com".
func matchDomain(host string, list []string) bool {
	return matchHostList(host, list, true)
}

// matchAccessHost matches --only/--stop entries where bare non-wildcard domains
// require exact equality, while wildcard patterns (*.a.com, **.a.com, ?.a.com)
// and IP/IP-wildcards retain their documented matching rules.
func matchAccessHost(host string, list []string) bool {
	return matchHostList(host, list, false)
}

func matchHostList(host string, list []string, suffix bool) bool {
	// Strip port if present
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = normalizeDomain(host)
	for _, d := range list {
		d = normalizeDomain(d)
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, "*?") {
			if wildcardHost(d, host) {
				return true
			}
			continue
		}
		if ip := net.ParseIP(d); ip != nil {
			if ip.Equal(net.ParseIP(host)) {
				return true
			}
			continue
		}
		if host == d || (suffix && strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}

func wildcardHost(pattern, host string) bool {
	if pattern == "*" || pattern == "**" {
		return host != ""
	}
	labels := strings.Split(host, ".")
	parts := strings.Split(pattern, ".")
	if parts[0] == "**" {
		parts = parts[1:]
		if len(labels) <= len(parts) {
			return false
		}
		labels = labels[len(labels)-len(parts):]
	}
	if len(labels) != len(parts) {
		return false
	}
	for i, part := range parts {
		if labels[i] == "" || !wildcardMatch(part, labels[i]) {
			return false
		}
	}
	return true
}

type AccessFilter struct {
	only      []string
	stop      []string
	stopPorts map[int]struct{}
	onlyConfigured bool
	invalid        bool
}

type RewriteRule struct {
	From string
	To   string
}

type Rewriter struct {
	rules []RewriteRule
}

func NewRewriter(spec string) *Rewriter {
	r, _ := LoadRewriter(spec)
	return r
}

func LoadRewriter(spec string) (*Rewriter, error) {
	r := &Rewriter{}
	if spec == "" {
		return r, nil
	}
	lines, err := LoadFromSpecStrict(spec)
	if err != nil {
		return nil, fmt.Errorf("read rewrite rules: %w", err)
	}
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 1 {
			fields = strings.SplitN(fields[0], "=", 2)
		}
		if len(fields) != 2 || fields[0] == "" {
			return nil, fmt.Errorf("rewrite rule %d requires a source and a destination", i+1)
		}
		target, err := utils.NormalizeHTTPAuthority(fields[1], 0)
		if err != nil {
			return nil, fmt.Errorf("rewrite rule %d destination: %w", i+1, err)
		}
		r.rules = append(r.rules, RewriteRule{From: fields[0], To: target})
	}
	return r, nil
}

func (r *Rewriter) Rewrite(target string) string {
	if r == nil {
		return target
	}
	for _, rule := range r.rules {
		if targetMatch(rule.From, target) {
			return rule.To
		}
	}
	return target
}

func targetMatch(pattern, target string) bool {
	if strings.ContainsAny(pattern, "*?") {
		patternHost, patternPort, patternErr := net.SplitHostPort(pattern)
		host, port, err := net.SplitHostPort(target)
		if patternErr == nil && err == nil {
			return wildcardHost(patternHost, host) && wildcardMatch(patternPort, port)
		}
		return wildcardMatch(pattern, target)
	}
	return strings.EqualFold(pattern, target)
}

func NewAccessFilter(onlySpec, stopSpec, stopPortSpec string) *AccessFilter {
	f := &AccessFilter{stopPorts: make(map[int]struct{})}
	if onlySpec != "" {
		f.onlyConfigured = true
		f.only, f.invalid = loadSpecState(onlySpec)
	}
	if stopSpec != "" && !f.onlyConfigured {
		var invalid bool
		f.stop, invalid = loadSpecState(stopSpec)
		f.invalid = f.invalid || invalid
	}
	if stopPortSpec != "" {
		ports, invalid := loadSpecState(stopPortSpec)
		f.invalid = f.invalid || invalid
		for _, p := range ports {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err == nil && n > 0 && n <= 65535 {
				f.stopPorts[n] = struct{}{}
			} else {
				f.invalid = true
			}
		}
	}
	return f
}

func (f *AccessFilter) Allow(target string) bool {
	if f == nil {
		return true
	}
	if f.invalid {
		return false
	}
	host := target
	if h, port, err := net.SplitHostPort(target); err == nil {
		host = h
		n, _ := strconv.Atoi(port)
		if _, blocked := f.stopPorts[n]; blocked {
			return false
		}
	}
	if f.onlyConfigured {
		return matchAccessHost(host, f.only)
	}
	if len(f.stop) > 0 {
		return !matchAccessHost(host, f.stop)
	}
	return true
}

// IPFilter holds IP allow/deny lists.
type IPFilter struct {
	mu      sync.RWMutex
	allowed []string
	denied  []string
	allowConfigured bool
	invalid         bool
}

func NewIPFilter(allowFile, denyFile string) *IPFilter {
	f := &IPFilter{}
	if allowFile != "" {
		f.allowConfigured = true
		f.allowed, f.invalid = loadSpecState(allowFile)
	}
	if denyFile != "" && !f.allowConfigured {
		var invalid bool
		f.denied, invalid = loadSpecState(denyFile)
		f.invalid = f.invalid || invalid
	}
	for _, entry := range append(append([]string(nil), f.allowed...), f.denied...) {
		if !validIPFilterEntry(entry) {
			f.invalid = true
			break
		}
	}
	return f
}

// Allow returns false if the IP should be rejected.
// If allowlist is set: IP must be in it.
// If denylist is set: IP must not be in it.
// If both are set: only allowlist is checked.
func (f *IPFilter) Allow(addr string) bool {
	if f == nil {
		return true
	}
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		ip = addr
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.invalid {
		return false
	}
	if f.allowConfigured {
		return matchIP(ip, f.allowed)
	}
	if len(f.denied) > 0 {
		return !matchIP(ip, f.denied)
	}
	return true
}

func matchIP(ip string, list []string) bool {
	ip = strings.Trim(ip, "[]")
	parsed := net.ParseIP(ip)
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, cidr, err := net.ParseCIDR(entry)
			if err == nil && parsed != nil && cidr.Contains(parsed) {
				return true
			}
		} else if strings.ContainsAny(entry, "*?") {
			if wildcardMatch(entry, ip) {
				return true
			}
		} else if candidate := net.ParseIP(strings.Trim(entry, "[]")); candidate != nil {
			if parsed != nil && candidate.Equal(parsed) {
				return true
			}
		} else if entry == ip {
			return true
		}
	}
	return false
}

func wildcardMatch(pattern, value string) bool {
	pattern = strings.ToLower(pattern)
	value = strings.ToLower(value)
	return wildcardMatchRunes([]rune(pattern), []rune(value))
}

func wildcardMatchRunes(pattern, value []rune) bool {
	patternIndex, valueIndex := 0, 0
	starIndex, starValueIndex := -1, 0
	for valueIndex < len(value) {
		if patternIndex < len(pattern) && (pattern[patternIndex] == '?' || pattern[patternIndex] == value[valueIndex]) {
			patternIndex++
			valueIndex++
			continue
		}
		if patternIndex < len(pattern) && pattern[patternIndex] == '*' {
			starIndex = patternIndex
			starValueIndex = valueIndex
			patternIndex++
			continue
		}
		if starIndex >= 0 {
			patternIndex = starIndex + 1
			starValueIndex++
			valueIndex = starValueIndex
			continue
		}
		return false
	}
	for patternIndex < len(pattern) && pattern[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(pattern)
}

func loadLines(filename string) ([]string, error) {
	data, err := utils.ReadFileLimit(filename, maxFilterSpecSize)
	if err != nil {
		return nil, err
	}
	return splitLinesStrict(string(data))
}

// LoadFromSpec loads a domain/IP list from various spec formats:
// - "file://path"  → read from file
// - "base64://..."  → base64-decoded content
// - "str://line1,line2" → comma-separated inline
// - plain path     → read from file
func LoadFromSpec(spec string) []string {
	lines, _ := LoadFromSpecStrict(spec)
	return lines
}

// LoadFromSpecStrict returns an error for unreadable or malformed policy data.
func LoadFromSpecStrict(spec string) ([]string, error) {
	if len(spec) > maxFilterSpecSize*2 {
		return nil, fmt.Errorf("filter spec is too large")
	}
	switch {
	case strings.HasPrefix(spec, "file://"):
		if spec[7:] == "" {
			return nil, fmt.Errorf("empty filter file path")
		}
		return loadLines(spec[7:])
	case strings.HasPrefix(spec, "base64://"):
		data, err := decodeBase64Strict(spec[9:])
		if err != nil {
			return nil, err
		}
		return splitLinesStrict(data)
	case strings.HasPrefix(spec, "str://"):
		return splitLinesStrict(strings.ReplaceAll(spec[6:], ",", "\n"))
	default:
		return loadLines(spec)
	}
}

func decodeBase64Strict(s string) (string, error) {
	for len(s)%4 != 0 {
		s += "="
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("decode filter base64: %w", err)
	}
	if len(b) > maxFilterSpecSize {
		return "", fmt.Errorf("decoded filter spec exceeds %d bytes", maxFilterSpecSize)
	}
	return string(b), nil
}

func splitLines(s string) []string {
	lines, _ := splitLinesStrict(s)
	return lines
}

func splitLinesStrict(s string) ([]string, error) {
	if len(s) > maxFilterSpecSize {
		return nil, fmt.Errorf("filter content exceeds %d bytes", maxFilterSpecSize)
	}
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if len(line) > maxFilterLineSize {
			return nil, fmt.Errorf("filter line exceeds %d bytes", maxFilterLineSize)
		}
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

func loadSpecState(spec string) ([]string, bool) {
	lines, err := LoadFromSpecStrict(spec)
	return lines, err != nil
}

func normalizeDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strings.Trim(value, "[]"))), ".")
}

func validIPFilterEntry(entry string) bool {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return false
	}
	if strings.Contains(entry, "/") {
		_, _, err := net.ParseCIDR(entry)
		return err == nil
	}
	if strings.ContainsAny(entry, "*?") {
		for _, r := range entry {
			if (r < '0' || r > '9') && r != '.' && r != ':' && r != '*' && r != '?' &&
				(r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
				return false
			}
		}
		return true
	}
	return net.ParseIP(strings.Trim(entry, "[]")) != nil
}
