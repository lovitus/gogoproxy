// Package dns implements a secure DNS proxy that forwards DNS queries
// through an upstream proxy connection.
package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/gobwas/glob"
	lru "github.com/hashicorp/golang-lru/v2"
	mdns "github.com/miekg/dns"
	"github.com/shadowsocks/go-shadowsocks2/socks"
	"golang.org/x/net/dns/dnsmessage"
	"goproxy/filter"
	"goproxy/services/socks5/wire"
	"goproxy/transport"
	"goproxy/utils"
)

type Config struct {
	LocalAddrs       []string // TCP and UDP listen addresses
	ParentAddrs      []string // upstream DNS or proxy addresses
	ParentProto      string   // http | socks | dns
	ParentAuth       string
	ParentType       string // tcp | tls
	CertFile         string
	KeyFile          string
	CertBytes        []byte
	KeyBytes         []byte
	CABytes          []byte
	EncryptKey       string
	ParentEncryptKey string
	Compress         bool
	KCPKey           string
	KCPConfig        *transport.KCPConfig
	Timeout          time.Duration
	CacheTTL         time.Duration // zero selects the upstream record TTL
	CacheFile        string
	QueryServers     []string
	HostsFile        string
	ForwardFile      string
	DefaultMode      string
	DNSInterface     string
	IPAllowFile      string
	IPDenyFile       string
}

type Service struct {
	lifecycle   sync.Mutex
	workers     sync.WaitGroup
	stopped     bool
	querySlots  chan struct{}
	kcpSessions transport.KCPSessionPool
	cfg         Config
	parentUser  *url.Userinfo
	cache       *lru.Cache[queryKey, *cachedReply]
	cancel      context.CancelFunc
	listeners   []*dnsListener
	hosts       atomic.Pointer[hostRules]
	forwards    nameRules[[]string]
	systemDNS   systemResolvers
	ipFilt      *filter.IPFilter
}

func New(cfg Config) (*Service, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.DefaultMode))
	if mode != "" && mode != "proxy" && mode != "direct" && mode != "system" {
		return nil, fmt.Errorf("invalid DNS default mode %q", cfg.DefaultMode)
	}
	proto := normalizeParentProto(cfg.ParentProto)
	if proto != "http" && proto != "socks" && proto != "dns" {
		return nil, fmt.Errorf("invalid DNS parent protocol %q", cfg.ParentProto)
	}
	cfg.DefaultMode = mode
	if cfg.Timeout < 0 || cfg.CacheTTL < 0 {
		return nil, fmt.Errorf("DNS timeout and cache TTL must be non-negative")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15 * time.Second
	}
	cache, err := lru.New[queryKey, *cachedReply](maxCacheEntries)
	if err != nil {
		return nil, err
	}
	s := &Service{cfg: cfg, cache: cache, ipFilt: filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile), querySlots: make(chan struct{}, maxConcurrentDNSQueries)}
	if cfg.ParentAuth != "" {
		user, pass, found := strings.Cut(cfg.ParentAuth, ":")
		if !found || proto == "dns" {
			return nil, errors.New("DNS parent authentication requires an HTTP or SOCKS proxy and user:pass")
		}
		if proto == "socks" && (len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255) {
			return nil, errors.New("SOCKS5 credentials must each contain 1 to 255 bytes")
		}
		s.parentUser = url.UserPassword(user, pass)
	}
	if s.cfg.DefaultMode == "" {
		s.cfg.DefaultMode = "proxy"
	}
	if len(s.cfg.QueryServers) == 0 {
		s.cfg.QueryServers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	}
	if cfg.HostsFile != "" {
		if err := s.reloadHosts(); err != nil {
			return nil, err
		}
	}
	if cfg.ForwardFile != "" {
		lines, err := filter.LoadFromSpecStrict(cfg.ForwardFile)
		if err != nil {
			return nil, fmt.Errorf("DNS forward rules: %w", err)
		}
		s.forwards, err = loadForwards(lines)
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Service) reloadHosts() error {
	lines, err := filter.LoadFromSpecStrict(s.cfg.HostsFile)
	if err != nil {
		return fmt.Errorf("DNS hosts: %w", err)
	}
	hosts, err := loadHosts(lines)
	if err != nil {
		return err
	}
	s.hosts.Store(&hosts)
	return nil
}

func (s *Service) Start(ctx context.Context) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.stopped || s.cancel != nil {
		return fmt.Errorf("dns service already started or stopped")
	}
	if len(s.cfg.LocalAddrs) == 0 {
		return fmt.Errorf("dns requires at least one local listen address")
	}
	if s.cfg.DefaultMode == "proxy" && len(s.cfg.ParentAddrs) == 0 {
		return errors.New("DNS default proxy mode requires a parent")
	}
	for _, addr := range s.cfg.LocalAddrs {
		pc, err := listenDNS(ctx, addr)
		if err != nil {
			for _, opened := range s.listeners {
				_ = opened.Close()
			}
			s.listeners = nil
			return fmt.Errorf("dns listen %s: %w", addr, err)
		}
		s.listeners = append(s.listeners, pc)
	}
	ctx, s.cancel = context.WithCancel(ctx)
	if path := s.cfg.HostsFile; path != "" && !strings.HasPrefix(path, "str://") && !strings.HasPrefix(path, "base64://") {
		s.workers.Go(func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := s.reloadHosts(); err != nil {
						utils.Warn("DNS hosts reload: %v", err)
					}
				}
			}
		})
	}
	if s.cfg.CacheFile != "" {
		if err := s.loadCache(); err != nil {
			utils.Warn("DNS cache load: %v", err)
		}
		s.workers.Go(func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.saveCache()
				}
			}
		})
	}
	for _, listener := range s.listeners {
		utils.Info("dns proxy listening on %s", listener.LocalAddr())
		s.workers.Go(func() { s.serveUDP(ctx, listener.dnsPacketConn) })
		s.workers.Go(func() { s.serveTCP(ctx, listener.tcp) })
	}
	context.AfterFunc(ctx, s.Stop)
	return nil
}

func (s *Service) Stop() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.stopped {
		return
	}
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	for _, listener := range s.listeners {
		_ = listener.Close()
	}
	s.kcpSessions.Close()
	s.workers.Wait()
	if s.cfg.CacheFile != "" && s.cancel != nil {
		s.saveCache()
	}
}

func (s *Service) serveUDP(ctx context.Context, pc *dnsPacketConn) {
	defer pc.Close()
	buf := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, session, err := pc.readQuery(buf)
		if err != nil {
			return
		}
		caddr := session.RemoteAddr()
		if !s.ipFilt.Allow(caddr.String()) {
			utils.Info("dns: IP blocked: %s", caddr)
			continue
		}
		select {
		case s.querySlots <- struct{}{}:
		default:
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			defer func() { <-s.querySlots }()
			resp, err := s.forwardQuery(ctx, query)
			if err != nil {
				utils.Warn("dns forward: %v", err)
				return
			}
			if resp == nil {
				return
			}
			if _, err := pc.writeReply(resp, session); err != nil && ctx.Err() == nil {
				utils.Warn("dns reply: %v", err)
			}
		}()
	}
}

func (s *Service) forwardQuery(ctx context.Context, query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	if header.Response {
		return nil, fmt.Errorf("received DNS response on query listener")
	}
	if binary.BigEndian.Uint16(query[4:]) != 1 {
		return newDNSReply(header, nil, mdns.RcodeFormatError).Pack()
	}
	var request mdns.Msg
	if err := utils.UnpackDNSMessage(query, &request); err != nil {
		question, err := singleDNSQuestion(query)
		if err != nil {
			return newDNSReply(header, nil, mdns.RcodeFormatError).Pack()
		}
		return newDNSReply(header, &question, mdns.RcodeFormatError).Pack()
	}
	question := request.Question[0]
	if header.OpCode != 0 {
		return newDNSReply(header, &question, mdns.RcodeNotImplemented).Pack()
	}
	name, qtype := mdns.CanonicalName(question.Name), question.Qtype
	if question.Qclass == mdns.ClassINET {
		if resp, ok := s.hostsResponse(query, name, qtype); ok {
			return resp, nil
		}
	}
	key, cacheable := dnsQueryKey(&request, len(query))
	if cacheable {
		if entry, ok := s.cache.Get(key); ok {
			if packet := entry.forID(header.ID); packet != nil {
				return packet, nil
			}
		}
	}
	resolvers := s.forwardServers(name)
	matchedRule := len(resolvers) > 0
	if !matchedRule {
		resolvers = []string{s.cfg.DefaultMode}
	}
	response, err := s.queryForwardResolvers(ctx, query, name, qtype, resolvers)
	if matchedRule && errors.Is(err, errEmptyProxyAnswers) {
		if _, exact := s.forwards.values[dnsRuleKey{name: dnsRuleName(name, false)}]; exact {
			// v15.2 falls through an empty exact rule to the default route once.
			// Authentication and exchange failures must not enter this fallback.
			response, err = s.queryForwardResolvers(ctx, query, name, qtype, []string{s.cfg.DefaultMode})
			matchedRule = false
		}
	}
	if errors.Is(err, errEmptyProxyAnswers) || errors.Is(err, errUnansweredProxyDNS) {
		if matchedRule {
			return nil, nil
		}
		return []byte{}, nil
	}
	if errors.Is(err, errProxyDNSExchange) {
		// A failed proxy exchange is silent on the wire. Keep its cause for the service log.
		return nil, err
	}
	if err != nil && ctx.Err() == nil {
		utils.Warn("dns resolver: %v", err)
		return newDNSReply(header, &question, mdns.RcodeServerFailure).Pack()
	}
	if err == nil && cacheable {
		if msg, ok := cacheableResponse(response); ok {
			s.cache.Add(key, newCachedReply(msg, response, s.cfg.CacheTTL))
		}
	}
	return response, err
}

func singleDNSQuestion(packet []byte) (mdns.Question, error) {
	if len(packet) < 12 || binary.BigEndian.Uint16(packet[4:]) != 1 {
		return mdns.Question{}, errors.New("expected one DNS question")
	}
	q, _, err := utils.UnpackDNSQuestion(packet, 12)
	return q, err
}

func newDNSReply(header dnsmessage.Header, question *mdns.Question, code int) *mdns.Msg {
	reply := &mdns.Msg{
		MsgHdr: mdns.MsgHdr{Id: header.ID, Response: true, Opcode: int(header.OpCode), Rcode: code,
			RecursionDesired: header.RecursionDesired, RecursionAvailable: true, CheckingDisabled: header.CheckingDisabled},
		Compress: true,
	}
	if question != nil {
		reply.Question = []mdns.Question{*question}
	}
	return reply
}

func (s *Service) queryForwardResolvers(ctx context.Context, query []byte, name string, qtype uint16, resolvers []string) ([]byte, error) {
	return s.firstDNSAnswer(ctx, len(resolvers), firstValidReply, func(ctx context.Context, i int) ([]byte, error) {
		resolver := strings.TrimSpace(resolvers[i])
		switch strings.ToLower(resolver) {
		case "proxy":
			return s.queryDNSServers(ctx, query)
		case "direct":
			return s.queryFastest(ctx, query, s.cfg.QueryServers, false)
		case "system":
			sysCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
			defer cancel()
			return s.systemResponse(sysCtx, query, name, qtype)
		default:
			return s.queryDirect(ctx, query, ensurePort(resolver, "53"))
		}
	})
}

func (s *Service) queryDNSServers(ctx context.Context, query []byte) ([]byte, error) {
	if len(s.cfg.ParentAddrs) == 0 {
		return nil, errors.New("DNS proxy rule requires a parent")
	}
	if normalizeParentProto(s.cfg.ParentProto) == "dns" {
		return s.queryFastest(ctx, query, s.cfg.ParentAddrs, true)
	}
	return s.queryProxyFastest(ctx, query, s.cfg.QueryServers)
}

func (s *Service) queryFastest(ctx context.Context, query []byte, servers []string, proxied bool) ([]byte, error) {
	policy := firstValidReply
	if proxied {
		// The raw TCP DNS parent is a local extension to the HTTP/SOCKS modes.
		policy = preferResolvedReply
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.cfg.Timeout)
		defer cancel()
	}
	return s.firstDNSAnswer(ctx, len(servers), policy, func(ctx context.Context, i int) ([]byte, error) {
		server := ensurePort(servers[i], "53")
		if proxied {
			return s.queryTCP(ctx, query, server)
		}
		return s.queryDirect(ctx, query, server)
	})
}

func (s *Service) queryDirect(ctx context.Context, query []byte, server string) ([]byte, error) {
	if addr, err := netip.ParseAddrPort(server); err == nil && s.listensOnDNS(addr) {
		return nil, fmt.Errorf("DNS upstream points to the DNS listener")
	}
	return utils.ExchangeDirectDNS(ctx, query, server, s.cfg.Timeout, s.cfg.DNSInterface)
}

func (s *Service) queryProxyFastest(ctx context.Context, query []byte, dnsServers []string) ([]byte, error) {
	return s.firstDNSAnswer(ctx, len(s.cfg.ParentAddrs)*len(dnsServers), requireAnswerSection, func(ctx context.Context, i int) ([]byte, error) {
		return s.queryViaProxy(ctx, query, s.cfg.ParentAddrs[i/len(dnsServers)], ensurePort(dnsServers[i%len(dnsServers)], "53"))
	})
}

type dnsReplyPolicy uint8

var (
	errEmptyProxyAnswers  = errors.New("no DNS proxy answer before collection timeout")
	errUnansweredProxyDNS = errors.New("DNS proxy collection ended with unanswered exchanges")
	errProxyDNSExchange   = errors.New("DNS proxy exchange failed")
)

const (
	firstValidReply dnsReplyPolicy = iota
	requireAnswerSection
	preferResolvedReply
)

func (s *Service) firstDNSAnswer(ctx context.Context, count int, policy dnsReplyPolicy, query func(context.Context, int) ([]byte, error)) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	type result struct {
		resp    []byte
		err     error
		expired bool
	}
	ch := make(chan result, count+1)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	for i := range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := query(ctx, i)
			ch <- result{resp: resp, err: err}
		}()
	}
	if policy == requireAnswerSection {
		// Queue the cutoff with the results so it cannot overtake an answer
		// or error already submitted by a worker.
		window := time.Until(time.Now().Add(s.cfg.Timeout).Add(time.Second))
		timer := time.AfterFunc(window, func() { ch <- result{expired: true} })
		defer timer.Stop()
	}
	var lastErr error
	var failureReply []byte
	var empty, unanswered int
	for remaining := count; remaining > 0 || policy == requireAnswerSection; {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-ch:
			if r.expired {
				if lastErr != nil {
					return nil, errors.Join(errProxyDNSExchange, lastErr)
				}
				if empty != count {
					return nil, errUnansweredProxyDNS
				}
				return nil, errEmptyProxyAnswers
			}
			remaining--
			if errors.Is(r.err, errEmptyProxyAnswers) {
				empty++
				continue
			}
			if errors.Is(r.err, errUnansweredProxyDNS) {
				unanswered++
				continue
			}
			var msg mdns.Msg
			if r.err == nil {
				r.err = msg.Unpack(r.resp)
			}
			if r.err != nil {
				if !errors.Is(lastErr, errProxyDNSExchange) {
					lastErr = r.err
				}
				continue
			}
			switch {
			case policy == requireAnswerSection && len(msg.Answer) == 0:
				empty++
			case policy == preferResolvedReply && msg.Rcode != mdns.RcodeSuccess && msg.Rcode != mdns.RcodeNameError:
				if failureReply == nil {
					failureReply = r.resp
				}
			default:
				return r.resp, nil
			}
		}
	}
	if failureReply != nil {
		return failureReply, nil
	}
	if empty+unanswered != 0 && empty+unanswered == count {
		if unanswered != 0 {
			return nil, errUnansweredProxyDNS
		}
		return nil, errEmptyProxyAnswers
	}
	if empty+unanswered != 0 && lastErr != nil {
		return nil, errors.Join(errProxyDNSExchange, lastErr)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DNS resolver answered")
	}
	return nil, lastErr
}

func (s *Service) queryViaProxy(ctx context.Context, query []byte, parentAddr, dnsServer string) ([]byte, error) {
	dnsServer, err := utils.NormalizeHTTPAuthority(dnsServer, 0)
	if err != nil {
		return nil, err
	}
	conn, err := s.dialParent(ctx, parentAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(s.cfg.Timeout)); err != nil {
		return nil, err
	}
	stream := conn
	switch proto := normalizeParentProto(s.cfg.ParentProto); proto {
	case "http":
		stream, err = utils.ConnectHTTPProxy(conn, dnsServer, s.parentUser, utils.ProxyHeaderLimit)
		if err != nil {
			return nil, err
		}
	case "socks":
		if err := socks5ProxyConnect(conn, dnsServer, s.parentUser); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported DNS parent protocol %q", s.cfg.ParentProto)
	}
	// The handshake is complete. The collection cutoff, an earlier winner,
	// or service shutdown cancels ctx and closes this stream.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return utils.ExchangeDNSStream(stream, stream, query)
}

func (s *Service) dialParent(ctx context.Context, addr string) (net.Conn, error) {
	pOpts := transport.Options{
		KCPSessions: &s.kcpSessions,
		Type:        s.cfg.ParentType,
		CertFile:    s.cfg.CertFile,
		KeyFile:     s.cfg.KeyFile,
		CertBytes:   s.cfg.CertBytes,
		KeyBytes:    s.cfg.KeyBytes,
		CABytes:     s.cfg.CABytes,
		EncryptKey:  s.parentEncryptKey(),
		Compress:    s.cfg.Compress,
		KCPKey:      s.cfg.KCPKey,
		KCPConfig:   s.cfg.KCPConfig,
		Timeout:     s.cfg.Timeout,
	}
	dialer, err := transport.NewDialer(pOpts)
	if err != nil {
		return nil, err
	}
	conn, err := dialer.Dial(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("dial dns parent %s: %w", addr, err)
	}
	return conn, nil
}

func (s *Service) parentEncryptKey() string {
	if s.cfg.ParentEncryptKey != "" {
		return s.cfg.ParentEncryptKey
	}
	return s.cfg.EncryptKey
}

func (s *Service) queryTCP(ctx context.Context, query []byte, upAddr string) ([]byte, error) {
	conn, err := s.dialParent(ctx, upAddr)
	if err != nil {
		return nil, fmt.Errorf("dial dns upstream %s: %w", upAddr, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := conn.SetDeadline(time.Now().Add(s.cfg.Timeout)); err != nil {
		return nil, err
	}

	return utils.ExchangeDNSStream(conn, conn, query)
}

func socks5ProxyConnect(conn net.Conn, target string, credentials *url.Userinfo) error {
	addr := socks.ParseAddr(target)
	if addr == nil {
		return fmt.Errorf("invalid SOCKS5 DNS destination")
	}
	port := len(addr) - 2
	pass, _ := credentials.Password()
	_, err := wire.Connect(conn, addr[:port], binary.BigEndian.Uint16(addr[port:]), credentials.Username(), pass)
	return err
}

func normalizeParentProto(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", "http", "https":
		return "http"
	case "socks", "socks5":
		return "socks"
	case "dns", "tcp":
		return "dns"
	default:
		return strings.ToLower(strings.TrimSpace(proto))
	}
}

type nameRules[V any] struct {
	values map[dnsRuleKey]V
	globs  []compiledRule
}

type dnsRuleKey struct {
	name    string
	pattern bool
}

type compiledRule struct {
	key     dnsRuleKey
	matcher *glob.Pattern
}

var dnsPresentationEscape = regexp.MustCompile(`\\[0-9]{3}|\\.`)

func (r *nameRules[V]) set(name string, value V) error {
	if strings.IndexByte(name, 0) >= 0 {
		return errors.New("unexpected NUL in DNS rule")
	}
	pattern := strings.ContainsAny(name, `*?[{`)
	if pattern && strings.ContainsRune(name, '\\') {
		pattern = strings.ContainsAny(dnsPresentationEscape.ReplaceAllString(name, ""), `*?[{`)
	}
	key := dnsRuleKey{dnsRuleName(name, pattern), pattern}
	if r.values == nil {
		r.values = make(map[dnsRuleKey]V)
	}
	if _, exists := r.values[key]; !exists && pattern {
		matcher, err := glob.Compile(key.name, '.')
		if err != nil {
			return err
		}
		r.globs = append(r.globs, compiledRule{key, matcher})
	}
	r.values[key] = value
	return nil
}

func (r *nameRules[V]) lookup(name string) (V, bool) {
	name = dnsRuleName(name, false)
	if value, ok := r.values[dnsRuleKey{name: name}]; ok {
		return value, true
	}
	for _, g := range r.globs {
		if g.matcher.Match(name) {
			return r.values[g.key], true
		}
	}
	var zero V
	return zero, false
}

func dnsRuleName(name string, pattern bool) string {
	name = strings.TrimSuffix(mdns.CanonicalName(name), ".")
	if !strings.ContainsRune(name, '\\') {
		return name
	}
	// Decode presentation escapes for text files and glob matching. Only
	// real label separators stay dots. Escape NUL and backslash distinctly
	// so a binary label cannot collide with the marker for a literal dot.
	return dnsPresentationEscape.ReplaceAllStringFunc(name, func(escape string) string {
		literal := escape[1:]
		if len(literal) == 3 {
			if b, err := strconv.ParseUint(literal, 10, 8); err == nil {
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				literal = string([]byte{byte(b)})
			}
		}
		switch literal {
		case ".":
			literal = "\x00"
		case "\x00":
			literal = `\000`
		case `\`:
			literal = `\\`
		}
		if pattern {
			// These characters also have syntax inside alternatives or classes.
			if literal == "," || literal == "!" || literal == "-" {
				return `\` + literal
			}
			return glob.QuoteMeta(literal)
		}
		return literal
	})
}

type hostRules struct{ v4, v6 nameRules[net.IP] }

func loadHosts(lines []string) (hostRules, error) {
	var rules hostRules
	for i, line := range lines {
		fields := dnsRuleFields(line)
		if len(fields) == 0 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || len(fields) < 2 {
			return hostRules{}, fmt.Errorf("invalid DNS hosts entry %d", i+1)
		}
		family := &rules.v6
		if v4 := ip.To4(); v4 != nil {
			family, ip = &rules.v4, v4
		}
		for _, host := range fields[1:] {
			if err := family.set(host, ip); err != nil {
				return hostRules{}, fmt.Errorf("DNS hosts entry %d: %w", i+1, err)
			}
		}
	}
	return rules, nil
}

func loadForwards(lines []string) (nameRules[[]string], error) {
	var rules nameRules[[]string]
	var servers []string
	for i, line := range lines {
		fields := dnsRuleFields(line)
		if len(fields) == 0 {
			continue
		}
		// In the v15.2 resolve.rules format, a bare pattern continues
		// the previous resolver group. A new group never mutates an old one.
		if len(fields) > 1 {
			servers = nil
			for _, spec := range strings.FieldsFunc(strings.Join(fields[1:], " "), func(r rune) bool { return r == ',' || r == ' ' }) {
				switch strings.ToLower(spec) {
				case "proxy", "direct", "system":
					servers = append(servers, strings.ToLower(spec))
				default:
					address := ensurePort(spec, "53")
					host, port, err := net.SplitHostPort(address)
					n, portErr := strconv.ParseUint(port, 10, 16)
					if err != nil || portErr != nil || n == 0 || host == "" || strings.Contains(host, "#") {
						return nameRules[[]string]{}, fmt.Errorf("invalid resolver in DNS forward entry %d", i+1)
					}
					servers = append(servers, address)
				}
			}
			if len(servers) == 0 {
				return nameRules[[]string]{}, fmt.Errorf("empty resolver group in DNS forward entry %d", i+1)
			}
		}
		if err := rules.set(fields[0], servers); err != nil {
			return nameRules[[]string]{}, fmt.Errorf("DNS forward entry %d: %w", i+1, err)
		}
	}
	return rules, nil
}

// Preserve DNS presentation escapes. A comment starts at a field boundary,
// so an escaped space in a name and the #port in a resolver stay intact.
func dnsRuleFields(line string) []string {
	var fields []string
	start, escaped := -1, false
	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if unicode.IsSpace(r) {
			if start >= 0 {
				fields = append(fields, line[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			if r == '#' {
				return fields
			}
			start = i
		}
		escaped = r == '\\'
	}
	if start >= 0 {
		fields = append(fields, line[start:])
	}
	return fields
}

func (s *Service) hostsResponse(query []byte, name string, qtype uint16) ([]byte, bool) {
	hosts := s.hosts.Load()
	if hosts == nil {
		return nil, false
	}
	family := &hosts.v4
	switch qtype {
	case mdns.TypeA:
	case mdns.TypeAAAA:
		family = &hosts.v6
	default:
		return nil, false
	}
	ip, ok := family.lookup(name)
	if !ok {
		return nil, false
	}
	resp, err := buildDNSResponse(query, [][]byte{ip}, qtype, 3600)
	return resp, err == nil
}

func (s *Service) forwardServers(name string) []string {
	servers, _ := s.forwards.lookup(name)
	return servers
}

func (s *Service) systemResponse(ctx context.Context, query []byte, name string, qtype uint16) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := singleDNSQuestion(query)
	if err != nil {
		return nil, err
	}
	hostLookup := q.Qclass == mdns.ClassINET && (qtype == mdns.TypeA || qtype == mdns.TypeAAAA) && !strings.ContainsRune(name, '\\')
	// The OS host lookup can consult hosts/NSS as well as DNS. If its DNS
	// endpoint is our listener, forward only to the remaining nameservers.
	// Avoid reading resolver configuration for ordinary high-port host lookups.
	checkSystem := !hostLookup || runtime.GOOS == "darwin"
	for _, pc := range s.listeners {
		if pc.LocalAddr().(*net.UDPAddr).Port == 53 {
			checkSystem = true
			break
		}
	}
	if checkSystem {
		servers, err := s.systemDNS.servers(ctx, name)
		if err != nil {
			return nil, err
		}
		remaining := make([]netip.AddrPort, 0, len(servers))
		for _, server := range servers {
			if s.listensOnDNS(server) {
				hostLookup = false
			} else {
				remaining = append(remaining, server)
			}
		}
		if !hostLookup {
			return s.querySystemServers(ctx, query, remaining)
		}
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return newDNSReply(header, &q, mdns.RcodeNameError).Pack()
		}
		return nil, err
	}
	var answers [][]byte
	for _, ip := range ips {
		if qtype == 1 {
			if ip4 := ip.To4(); ip4 != nil {
				answers = append(answers, ip4)
			}
		} else if ip16 := ip.To16(); ip16 != nil && ip.To4() == nil {
			answers = append(answers, ip16)
		}
	}
	return buildDNSResponse(query, answers, qtype, 60)
}

func (s *Service) querySystemServers(ctx context.Context, query []byte, servers []netip.AddrPort) ([]byte, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no system DNS nameserver outside the DNS listener")
	}
	var lastErr error
	var failure []byte
	for i, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		timeout := s.cfg.Timeout
		if deadline, ok := ctx.Deadline(); ok {
			timeout = time.Until(deadline) / time.Duration(len(servers)-i)
		}
		resp, err := utils.ExchangeDirectDNS(ctx, query, server.String(), timeout, "")
		if err != nil {
			lastErr = err
			continue
		}
		var msg mdns.Msg
		if err := msg.Unpack(resp); err != nil {
			lastErr = err
			continue
		}
		if msg.Rcode == mdns.RcodeSuccess || msg.Rcode == mdns.RcodeNameError {
			return resp, nil
		}
		failure = resp
	}
	if failure != nil {
		return failure, nil
	}
	return nil, lastErr
}

func (s *Service) listensOnDNS(server netip.AddrPort) bool {
	for _, pc := range s.listeners {
		local := pc.LocalAddr().(*net.UDPAddr).AddrPort()
		if local.Port() != server.Port() {
			continue
		}
		ip := server.Addr().Unmap()
		if local.Addr().Unmap() == ip {
			return true
		}
		if local.Addr().IsUnspecified() {
			if ip.IsLoopback() {
				return true
			}
			addrs, _ := net.InterfaceAddrs()
			for _, addr := range addrs {
				p, err := netip.ParsePrefix(addr.String())
				if err == nil && p.Addr().Unmap() == ip.WithZone("") {
					return true
				}
			}
		}
	}
	return false
}

func buildDNSResponse(query []byte, answers [][]byte, qtype uint16, ttl uint32) ([]byte, error) {
	var parser dnsmessage.Parser
	requestHeader, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := singleDNSQuestion(query)
	if err != nil {
		return nil, err
	}
	if question.Qtype != qtype {
		return nil, fmt.Errorf("dns question type changed from %d to %d", question.Qtype, qtype)
	}
	reply := newDNSReply(requestHeader, &question, mdns.RcodeSuccess)
	header := mdns.RR_Header{Name: question.Name, Rrtype: qtype, Class: question.Qclass, Ttl: ttl}
	for _, answer := range answers {
		switch qtype {
		case mdns.TypeA:
			if len(answer) != net.IPv4len {
				return nil, fmt.Errorf("invalid A record size %d", len(answer))
			}
			reply.Answer = append(reply.Answer, &mdns.A{Hdr: header, A: net.IP(answer)})
		case mdns.TypeAAAA:
			if len(answer) != net.IPv6len {
				return nil, fmt.Errorf("invalid AAAA record size %d", len(answer))
			}
			reply.Answer = append(reply.Answer, &mdns.AAAA{Hdr: header, AAAA: net.IP(answer)})
		default:
			return nil, fmt.Errorf("unsupported local DNS answer type %d", qtype)
		}
	}
	return reply.Pack()
}

func ensurePort(addr, port string) string {
	if addr == "" {
		return addr
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if index := strings.LastIndex(addr, "#"); index > 0 {
		if parsedPort, err := strconv.Atoi(addr[index+1:]); err == nil && parsedPort > 0 && parsedPort <= 65535 {
			return net.JoinHostPort(strings.Trim(addr[:index], "[]"), strconv.Itoa(parsedPort))
		}
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}
