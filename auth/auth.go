// Package auth provides authentication for proxy services.
// Supports file-based auth (username:password per line) and API-based auth.
package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"goproxy/utils"
)

const (
	maxAuthFileSize       = 16 << 20
	maxAuthLineSize       = 1 << 20
	maxAuthCacheEntries   = 65536
	maxOutgoingCacheItems = 4096
)

// Authenticator validates credentials.
type Authenticator interface {
	Authenticate(user, pass, srcIP string) (ok bool, err error)
}

// Result carries optional per-user runtime policy returned by API auth headers.
type Result struct {
	OK            bool
	UserConns     int64
	IPConns       int64
	UserRate      int64
	IPRate        int64
	UserTotalRate int64
	IPTotalRate   int64
	PortTotalRate int64
	UserQPS       int64
	IPQPS         int64
	Upstream      string
	Outgoing      string
	RotationTime  time.Duration
}

// DirectOutgoing returns the API source address only when the policy has no upstream.
func (r Result) DirectOutgoing() string {
	if r.Upstream != "" {
		return ""
	}
	return r.Outgoing
}

type Request struct {
	User       string
	Pass       string
	SrcIP      string
	ClientAddr string
	LocalAddr  string
	Target     string
	Service    string
	SPS        bool
	// UDP association needs a fresh API decision after the SOCKS handshake.
	UDPAssociate bool `json:"-"`
	// Context bounds this individual callback. A nil context uses the API timeout alone.
	Context context.Context `json:"-"`
}

// ResultAuthenticator validates credentials and returns optional policy.
type ResultAuthenticator interface {
	AuthenticateResult(user, pass, srcIP string) (Result, error)
}

type RequestAuthenticator interface {
	AuthenticateRequest(req Request) (Result, error)
}

// CacheInvalidator removes cached decisions for a user or source IP.
type CacheInvalidator interface {
	InvalidateCache(user, srcIP string)
}

type closer interface {
	Close() error
}

// Close releases background resources owned by an authenticator.
func Close(a Authenticator) error {
	if c, ok := a.(closer); ok {
		return c.Close()
	}
	return nil
}

// CompositeAuth requires API approval when configured. Successful local
// credentials and matching IP rules take precedence over API policy.
type CompositeAuth struct {
	local  Authenticator
	api    Authenticator
	limits *IPLimit
}

func NewCompositeAuth(local, api Authenticator, ipLimitPath string) (*CompositeAuth, error) {
	a := &CompositeAuth{local: local, api: api}
	if ipLimitPath != "" {
		limits, err := NewIPLimit(ipLimitPath)
		if err != nil {
			return nil, err
		}
		a.limits = limits
	}
	return a, nil
}

func (a *CompositeAuth) Authenticate(user, pass, srcIP string) (bool, error) {
	result, err := a.AuthenticateRequest(Request{User: user, Pass: pass, SrcIP: srcIP})
	return result.OK, err
}

func (a *CompositeAuth) AuthenticateRequest(req Request) (Result, error) {
	apiResult, err := AuthenticateRequest(a.api, req)
	if err != nil || !apiResult.OK {
		return Result{}, err
	}
	localResult, err := AuthenticateRequest(a.local, req)
	if err != nil || (a.api == nil && !localResult.OK) {
		return Result{}, err
	}

	result := Result{OK: true}
	if localResult.OK {
		result = localResult
	}
	if a.limits != nil {
		mergePolicyPreferExisting(&result, a.limits.Lookup(req.SrcIP))
	}
	if a.api != nil {
		// A matching IP file limit precedes an API user limit for the same metric.
		if result.IPConns > 0 {
			apiResult.UserConns = 0
		}
		if result.IPRate > 0 {
			apiResult.UserRate = 0
		}
		mergePolicyPreferExisting(&result, apiResult)
	}
	// Services acquire both counters. The user counter needs a nonempty
	// username, so an anonymous request can still use its IP counter.
	if req.User != "" && result.UserConns > 0 {
		result.IPConns = 0
	}
	return result, nil
}

func (a *CompositeAuth) InvalidateCache(user, srcIP string) {
	InvalidateCache(a.local, user, srcIP)
	InvalidateCache(a.api, user, srcIP)
}

func (a *CompositeAuth) Close() error {
	localErr := Close(a.local)
	apiErr := Close(a.api)
	var limitsErr error
	if a.limits != nil {
		limitsErr = a.limits.Close()
	}
	return errors.Join(localErr, apiErr, limitsErr)
}

func mergePolicyPreferExisting(dst *Result, src Result) {
	if dst.UserConns == 0 {
		dst.UserConns = src.UserConns
	}
	if dst.IPConns == 0 {
		dst.IPConns = src.IPConns
	}
	if dst.UserRate == 0 {
		dst.UserRate = src.UserRate
	}
	if dst.IPRate == 0 {
		dst.IPRate = src.IPRate
	}
	if dst.UserTotalRate == 0 {
		dst.UserTotalRate = src.UserTotalRate
	}
	if dst.IPTotalRate == 0 {
		dst.IPTotalRate = src.IPTotalRate
	}
	if dst.PortTotalRate == 0 {
		dst.PortTotalRate = src.PortTotalRate
	}
	if dst.UserQPS == 0 {
		dst.UserQPS = src.UserQPS
	}
	if dst.IPQPS == 0 {
		dst.IPQPS = src.IPQPS
	}
	if dst.Upstream == "" {
		dst.Upstream = src.Upstream
	}
	if dst.Outgoing == "" {
		dst.Outgoing = src.Outgoing
	}
	if dst.RotationTime == 0 {
		dst.RotationTime = src.RotationTime
	}
}

func InvalidateCache(a Authenticator, user, srcIP string) {
	if invalidator, ok := a.(CacheInvalidator); ok {
		invalidator.InvalidateCache(user, srcIP)
	}
}

// UserConnLimiter tracks per-user concurrent connection limits.
type UserConnLimiter struct {
	mu    sync.Mutex
	conns map[string]int64
}

func NewUserConnLimiter() *UserConnLimiter {
	return &UserConnLimiter{conns: make(map[string]int64)}
}

func (l *UserConnLimiter) Acquire(user string, limit int64) (release func(), ok bool) {
	if limit <= 0 || user == "" {
		return func() {}, true
	}
	k := quotaIdentity{key: user, limiter: l}
	if !k.admitConns(limit) {
		return func() {}, false
	}
	return sync.OnceFunc(k.release), true
}

// TrackEstablishedTCP counts a TCP tunnel or an established SOCKS UDP control
// connection under its user and IP.
// Admission already holds the slots with positive limits. The remaining slots
// must also be visible if a later connection selects a different or tighter limit.
func TrackEstablishedTCP(user, clientAddr string, policy Result, users, ips *UserConnLimiter) (release func()) {
	ip, _, _ := net.SplitHostPort(clientAddr)
	userSlot := users.trackUnreserved(user, policy.UserConns)
	ipSlot := ips.trackUnreserved(ip, policy.IPConns)
	return sync.OnceFunc(func() {
		userSlot.release()
		ipSlot.release()
	})
}

func (l *UserConnLimiter) trackUnreserved(key string, limit int64) quotaIdentity {
	if key == "" || limit > 0 {
		return quotaIdentity{}
	}
	l.mu.Lock()
	l.conns[key]++
	l.mu.Unlock()
	return quotaIdentity{key: key, limiter: l, held: true}
}

// ConnQuota belongs to one handler. Successive approvals share its connection
// slots and the original per-second admission for each identity.
type ConnQuota struct {
	user, ip quotaIdentity
	rate     *utils.KeyedConnRateLimiter
}

type quotaIdentity struct {
	key     string
	limiter *UserConnLimiter
	held    bool
	ordinal int64 // One-based QPS position in the second when this key was charged.
}

// TCPQuota omits per-user QPS for an anonymous TCP admission. The caller keeps
// the original approval in case the SOCKS client requests a UDP association.
func (r Result) TCPQuota(user string) Result {
	if user == "" {
		r.UserQPS = 0
	}
	return r
}

// AcquireServiceConn applies the global limit only when no identity limit
// governs this connection. Release the service slot when forwarding ends.
func (r Result) AcquireServiceConn(user string, limiter *utils.ConcurrentLimiter) bool {
	if (user != "" && r.UserConns > 0) || r.IPConns > 0 {
		limiter.Track()
		return true
	}
	return limiter.TryAcquire()
}

// AcquireConnQuota applies the first approval to the service's shared counters.
func AcquireConnQuota(user, srcIP string, policy Result, users, ips *UserConnLimiter, rate *utils.KeyedConnRateLimiter) (*ConnQuota, bool) {
	q := &ConnQuota{
		user: quotaIdentity{key: user, limiter: users},
		ip:   quotaIdentity{key: srcIP, limiter: ips},
		rate: rate,
	}
	return q, q.Apply(policy)
}

// ApplyUDP charges a deferred anonymous user once, subject to both approvals.
func (q *ConnQuota) ApplyUDP(policy Result, greetingUserQPS int64) bool {
	if q.user.key == "" {
		policy.UserQPS = stricterPositive(greetingUserQPS, policy.UserQPS)
	}
	return q.Apply(policy)
}

// Apply enforces the positive limits in this approval, retaining any slots
// held for the TCP control connection. A refusal releases all concurrent slots.
func (q *ConnQuota) Apply(policy Result) bool {
	if q.user.admitConns(policy.UserConns) && q.ip.admitConns(policy.IPConns) && q.admitQPS(policy) {
		return true
	}
	q.Release()
	return false
}

func (q *ConnQuota) Release() {
	q.user.release()
	q.ip.release()
}

func (k *quotaIdentity) admitConns(limit int64) bool {
	if limit <= 0 || k.key == "" {
		return true
	}
	l := k.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	// Reconsider only the other live claims. Removing and replacing our own
	// slot under one lock also frees it immediately if the limit tightened.
	if k.held {
		l.conns[k.key]--
	}
	k.held = l.conns[k.key] < limit
	if k.held {
		l.conns[k.key]++
	}
	return k.held
}

func (k *quotaIdentity) release() {
	if !k.held {
		return
	}
	l := k.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conns[k.key]--
	if l.conns[k.key] == 0 {
		delete(l.conns, k.key)
	}
	k.held = false
}

func (q *ConnQuota) admitQPS(policy Result) bool {
	// Check both original positions before charging a newly limited identity.
	if (policy.UserQPS > 0 && q.user.ordinal > policy.UserQPS) ||
		(policy.IPQPS > 0 && q.ip.ordinal > policy.IPQPS) {
		return false
	}
	return q.user.chargeQPS(q.rate, "user:", policy.UserQPS) && q.ip.chargeQPS(q.rate, "ip:", policy.IPQPS)
}

func (k *quotaIdentity) chargeQPS(rate *utils.KeyedConnRateLimiter, prefix string, limit int64) bool {
	if limit <= 0 || k.ordinal > 0 {
		return true
	}
	var ok bool
	k.ordinal, ok = rate.AllowWithOrdinal(prefix+k.key, limit)
	return ok
}

// FileAuth reads username:password pairs from a file.
type FileAuth struct {
	mu        sync.RWMutex
	users     map[string]userRule
	path      string
	done      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

type userRule struct {
	password string
	result   Result
}

func NewFileAuth(path string) (*FileAuth, error) {
	a := &FileAuth{path: path, users: make(map[string]userRule), done: make(chan struct{}), closed: make(chan struct{})}
	if err := a.reload(); err != nil {
		return nil, err
	}
	go a.watchFile()
	return a, nil
}

func (a *FileAuth) reload() error {
	data, err := utils.ReadFileLimit(a.path, maxAuthFileSize)
	if err != nil {
		return fmt.Errorf("auth file open: %w", err)
	}
	users := make(map[string]userRule)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64<<10), maxAuthLineSize)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		user, rule, err := parseUserRule(line)
		if err != nil {
			return fmt.Errorf("auth file %s:%d: %w", a.path, lineNo, err)
		}
		if _, exists := users[user]; exists {
			return fmt.Errorf("auth file %s:%d: duplicate user %q", a.path, lineNo, user)
		}
		users[user] = rule
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("auth file %s: %w", a.path, err)
	}
	a.mu.Lock()
	a.users = users
	a.mu.Unlock()
	return nil
}

func (a *FileAuth) watchFile() {
	defer close(a.closed)
	var lastMod time.Time
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
			fi, err := os.Stat(a.path)
			if err == nil && fi.ModTime().After(lastMod) {
				lastMod = fi.ModTime()
				if err := a.reload(); err != nil {
					utils.Warn("reload auth file: %v", err)
				}
			}
		}
	}
}

func (a *FileAuth) Close() error {
	if a == nil {
		return nil
	}
	a.closeOnce.Do(func() { close(a.done) })
	<-a.closed
	return nil
}

func (a *FileAuth) Authenticate(user, pass, _ string) (bool, error) {
	result, err := a.AuthenticateResult(user, pass, "")
	return result.OK, err
}

func (a *FileAuth) AuthenticateResult(user, pass, _ string) (Result, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	rule, ok := a.users[user]
	if !ok {
		return Result{}, nil
	}
	if subtle.ConstantTimeCompare([]byte(rule.password), []byte(pass)) != 1 {
		return Result{}, nil
	}
	result := rule.result
	result.OK = true
	return result, nil
}

// StaticAuth holds a fixed list of user:pass pairs from CLI flags.
type StaticAuth struct {
	users map[string]userRule
}

func NewStaticAuth(pairs []string) *StaticAuth {
	a, err := NewStaticAuthStrict(pairs)
	if err != nil {
		return &StaticAuth{users: make(map[string]userRule)}
	}
	return a
}

func NewStaticAuthStrict(pairs []string) (*StaticAuth, error) {
	users := make(map[string]userRule)
	for _, p := range pairs {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		user, rule, err := parseUserRule(p)
		if err != nil {
			return nil, err
		}
		if _, exists := users[user]; exists {
			return nil, fmt.Errorf("duplicate static auth user %q", user)
		}
		users[user] = rule
	}
	return &StaticAuth{users: users}, nil
}

func (a *StaticAuth) Authenticate(user, pass, _ string) (bool, error) {
	result, err := a.AuthenticateResult(user, pass, "")
	return result.OK, err
}

func (a *StaticAuth) AuthenticateResult(user, pass, _ string) (Result, error) {
	if a == nil {
		return Result{}, nil
	}
	if rule, ok := a.users[user]; ok {
		if subtle.ConstantTimeCompare([]byte(rule.password), []byte(pass)) != 1 {
			return Result{}, nil
		}
		result := rule.result
		result.OK = true
		return result, nil
	}
	return Result{}, nil
}

// LocalAuth combines a file authenticator with static CLI user:pass pairs.
// FileAuth takes precedence for any username present in the file, rejecting
// wrong passwords without falling back to StaticAuth.
type LocalAuth struct {
	file   *FileAuth
	static *StaticAuth
}

// NewLocalAuth returns an authenticator combining file and static local users.
func NewLocalAuth(file *FileAuth, static *StaticAuth) Authenticator {
	if file == nil {
		if static == nil {
			return nil
		}
		return static
	}
	if static == nil {
		return file
	}
	return &LocalAuth{file: file, static: static}
}

func (a *LocalAuth) Authenticate(user, pass, srcIP string) (bool, error) {
	result, err := a.AuthenticateResult(user, pass, srcIP)
	return result.OK, err
}

func (a *LocalAuth) AuthenticateResult(user, pass, srcIP string) (Result, error) {
	if a.file != nil {
		a.file.mu.RLock()
		rule, exists := a.file.users[user]
		a.file.mu.RUnlock()
		if exists {
			if subtle.ConstantTimeCompare([]byte(rule.password), []byte(pass)) != 1 {
				return Result{}, nil
			}
			result := rule.result
			result.OK = true
			return result, nil
		}
	}
	if a.static != nil {
		return a.static.AuthenticateResult(user, pass, srcIP)
	}
	return Result{}, nil
}

func (a *LocalAuth) Close() error {
	return Close(a.file)
}

func parseUserRule(line string) (string, userRule, error) {
	parts := strings.SplitN(line, ":", 5)
	if len(parts) < 2 || parts[0] == "" {
		return "", userRule{}, fmt.Errorf("expected user:pass[:conns[:rate[:upstream]]]")
	}
	rule := userRule{password: parts[1]}
	if len(parts) > 2 && strings.TrimSpace(parts[2]) != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		if err != nil || n < 0 {
			return "", userRule{}, fmt.Errorf("invalid connection limit %q", parts[2])
		}
		rule.result.UserConns = n
	}
	if len(parts) > 3 && strings.TrimSpace(parts[3]) != "" {
		n, err := utils.ParseByteRate(parts[3])
		if err != nil {
			return "", userRule{}, fmt.Errorf("invalid rate %q: %w", parts[3], err)
		}
		rule.result.UserRate = n
	}
	if len(parts) > 4 {
		rule.result.Upstream = strings.TrimSpace(parts[4])
	}
	return parts[0], rule, nil
}

// IPLimitAuth overlays per-source-IP limits from an ip-limit file onto another authenticator.
type IPLimitAuth struct {
	inner  Authenticator
	limits *IPLimit
}

type IPLimit struct {
	mu        sync.RWMutex
	path      string
	exact     map[string]Result
	cidrs     []ipCIDRRule
	done      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

type ipCIDRRule struct {
	network *net.IPNet
	result  Result
}

func NewIPLimitAuth(inner Authenticator, path string) (*IPLimitAuth, error) {
	limits, err := NewIPLimit(path)
	if err != nil {
		return nil, err
	}
	return &IPLimitAuth{inner: inner, limits: limits}, nil
}

func NewIPLimit(path string) (*IPLimit, error) {
	limits := &IPLimit{
		path: path, exact: make(map[string]Result),
		done: make(chan struct{}), closed: make(chan struct{}),
	}
	if err := limits.reload(); err != nil {
		return nil, err
	}
	go limits.watchFile()
	return limits, nil
}

func (a *IPLimitAuth) Authenticate(user, pass, srcIP string) (bool, error) {
	result, err := a.AuthenticateRequest(Request{User: user, Pass: pass, SrcIP: srcIP})
	return result.OK, err
}

func (a *IPLimitAuth) AuthenticateRequest(req Request) (Result, error) {
	result := Result{OK: true}
	if a.inner != nil {
		var err error
		result, err = AuthenticateRequest(a.inner, req)
		if err != nil || !result.OK {
			return result, err
		}
	}
	if a.limits != nil {
		mergeIPPolicy(&result, a.limits.Lookup(req.SrcIP))
	}
	return result, nil
}

func (a *IPLimitAuth) InvalidateCache(user, srcIP string) {
	InvalidateCache(a.inner, user, srcIP)
}

func (a *IPLimitAuth) Close() error {
	innerErr := Close(a.inner)
	var limitsErr error
	if a.limits != nil {
		limitsErr = a.limits.Close()
	}
	return errors.Join(innerErr, limitsErr)
}

func (l *IPLimit) Lookup(srcIP string) Result {
	ipText := normalizeIP(srcIP)
	if ipText == "" {
		return Result{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if result, ok := l.exact[ipText]; ok {
		return result
	}
	parsed := net.ParseIP(ipText)
	if parsed == nil {
		return Result{}
	}
	for _, rule := range l.cidrs {
		if rule.network.Contains(parsed) {
			return rule.result
		}
	}
	return Result{}
}

func (l *IPLimit) reload() error {
	data, err := utils.ReadFileLimit(l.path, maxAuthFileSize)
	if err != nil {
		return fmt.Errorf("ip-limit file open: %w", err)
	}
	exact := make(map[string]Result)
	var cidrs []ipCIDRRule
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64<<10), maxAuthLineSize)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ipText, result, err := parseIPRule(line)
		if err != nil {
			return fmt.Errorf("ip-limit file %s:%d: %w", l.path, lineNo, err)
		}
		if _, network, err := net.ParseCIDR(ipText); err == nil {
			cidrs = append(cidrs, ipCIDRRule{network: network, result: result})
			continue
		}
		ipText = normalizeIP(ipText)
		if net.ParseIP(ipText) == nil {
			return fmt.Errorf("ip-limit file %s:%d: invalid IP %q", l.path, lineNo, ipText)
		}
		exact[ipText] = result
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	sort.SliceStable(cidrs, func(i, j int) bool {
		onesI, _ := cidrs[i].network.Mask.Size()
		onesJ, _ := cidrs[j].network.Mask.Size()
		return onesI > onesJ
	})
	l.mu.Lock()
	l.exact = exact
	l.cidrs = cidrs
	l.mu.Unlock()
	return nil
}

func (l *IPLimit) watchFile() {
	defer close(l.closed)
	var lastMod time.Time
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-ticker.C:
		}
		fi, err := os.Stat(l.path)
		if err == nil && fi.ModTime().After(lastMod) {
			lastMod = fi.ModTime()
			if err := l.reload(); err != nil {
				utils.Warn("reload ip-limit file: %v", err)
			}
		}
	}
}

func (l *IPLimit) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	<-l.closed
	return nil
}

func parseIPRule(line string) (string, Result, error) {
	parts, err := splitIPRule(line)
	if err != nil {
		return "", Result{}, err
	}
	result := Result{}
	if parts[1] != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil || n < 0 {
			return "", Result{}, fmt.Errorf("invalid connection limit %q", parts[1])
		}
		result.IPConns = n
	}
	if parts[2] != "" {
		n, err := utils.ParseByteRate(parts[2])
		if err != nil {
			return "", Result{}, fmt.Errorf("invalid rate %q: %w", parts[2], err)
		}
		result.IPRate = n
	}
	result.Upstream = strings.TrimSpace(parts[3])
	return parts[0], result, nil
}

func splitIPRule(line string) ([4]string, error) {
	var parts [4]string
	if strings.HasPrefix(line, "[") {
		end := strings.Index(line, "]")
		if end < 0 || end+1 >= len(line) || line[end+1] != ':' {
			return parts, fmt.Errorf("expected [ipv6]:conns:rate:upstream")
		}
		parts[0] = line[1:end]
		rest := strings.SplitN(line[end+2:], ":", 3)
		if len(rest) < 1 {
			return parts, fmt.Errorf("expected [ipv6]:conns[:rate[:upstream]]")
		}
		for i := range rest {
			parts[i+1] = strings.TrimSpace(rest[i])
		}
		return parts, nil
	}
	raw := strings.SplitN(line, ":", 4)
	if len(raw) < 1 || strings.TrimSpace(raw[0]) == "" {
		return parts, fmt.Errorf("expected ip:conns[:rate[:upstream]]")
	}
	for i := range raw {
		parts[i] = strings.TrimSpace(raw[i])
	}
	return parts, nil
}

func mergeIPPolicy(dst *Result, ip Result) {
	dst.IPConns = stricterPositive(dst.IPConns, ip.IPConns)
	dst.IPRate = stricterPositive(dst.IPRate, ip.IPRate)
	if dst.Upstream == "" {
		dst.Upstream = ip.Upstream
	}
}

func stricterPositive(current, candidate int64) int64 {
	switch {
	case current <= 0:
		return candidate
	case candidate <= 0:
		return current
	case candidate < current:
		return candidate
	default:
		return current
	}
}

func normalizeIP(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	return strings.Trim(addr, "[]")
}

// APIAuth sends the request context to the configured URL with GET.
// Only an HTTP 204 response from that endpoint authorizes the request.
type APIAuth struct {
	rawURL          string
	timeout         time.Duration
	successCache    time.Duration
	failCache       time.Duration
	transport       *http.Transport
	mu              sync.Mutex
	cache           map[[sha256.Size]byte]cacheEntry
	cacheGeneration uint64
	outgoingMu      sync.Mutex
	outgoing        map[string]outgoingEntry
}

type cacheEntry struct {
	result Result
	err    error
	expire time.Time
	user   string
	srcIP  string
}

type outgoingEntry struct {
	ip     string
	expire time.Time
}

func NewAPIAuth(rawURL string, timeout time.Duration) *APIAuth {
	return NewAPIAuthWithCache(rawURL, timeout, 0, 0)
}

func NewAPIAuthWithCache(rawURL string, timeout, successCache, failCache time.Duration) *APIAuth {
	return NewAPIAuthWithCacheProxy(rawURL, timeout, successCache, failCache, "")
}

func NewAPIAuthWithCacheProxy(rawURL string, timeout, successCache, failCache time.Duration, proxyURL string) *APIAuth {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	transport := utils.NewHTTPClient(timeout, proxyURL).Transport.(*http.Transport)
	if transport.Proxy != nil {
		resolveProxy := transport.Proxy
		transport.Proxy = func(req *http.Request) (*url.URL, error) {
			proxy, err := resolveProxy(req)
			if err != nil {
				// The proxy configuration error can quote its complete URL.
				return nil, errors.New("invalid auth proxy URL")
			}
			return proxy, nil
		}
	}
	return &APIAuth{
		rawURL:       rawURL,
		timeout:      timeout,
		successCache: successCache,
		failCache:    failCache,
		transport:    transport,
		cache:        make(map[[sha256.Size]byte]cacheEntry),
		outgoing:     make(map[string]outgoingEntry),
	}
}

func (a *APIAuth) Authenticate(user, pass, srcIP string) (bool, error) {
	result, err := a.AuthenticateResult(user, pass, srcIP)
	return result.OK, err
}

func (a *APIAuth) AuthenticateResult(user, pass, srcIP string) (Result, error) {
	return a.AuthenticateRequest(Request{User: user, Pass: pass, SrcIP: srcIP})
}

func (a *APIAuth) AuthenticateRequest(req Request) (Result, error) {
	if a == nil {
		return Result{}, fmt.Errorf("nil API authenticator")
	}
	ctx := req.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	useCache := !req.UDPAssociate && (a.successCache > 0 || a.failCache > 0)
	var key [sha256.Size]byte
	var generation uint64
	if useCache {
		key = authCacheKey(req)
		var entry cacheEntry
		var hit bool
		entry, generation, hit = a.getCached(key)
		if hit {
			return a.applyOutgoingSelection(entry.result), entry.err
		}
	}
	result, err := a.authenticateResultNoCache(ctx, req)
	// A caller canceling its own request makes no decision for the next client.
	if callerErr := ctx.Err(); callerErr != nil {
		return Result{}, callerErr
	}
	if useCache {
		a.setCached(key, generation, req, result, err)
	}
	return a.applyOutgoingSelection(result), err
}

func (a *APIAuth) applyOutgoingSelection(result Result) Result {
	if result.DirectOutgoing() == "" {
		return result
	}
	if selected, err := a.selectOutgoing(result.Outgoing, result.RotationTime); err == nil && selected != "" {
		result.Outgoing = selected
	}
	return result
}

func (a *APIAuth) selectOutgoing(raw string, rotation time.Duration) (string, error) {
	if rotation <= 0 {
		return selectOutgoingIP(raw)
	}
	key := raw + "\x00" + rotation.String()
	a.outgoingMu.Lock()
	entry, ok := a.outgoing[key]
	a.outgoingMu.Unlock()
	if ok && time.Now().Before(entry.expire) {
		return entry.ip, nil
	}
	ip, err := selectOutgoingIP(raw)
	if err != nil {
		return "", err
	}
	a.outgoingMu.Lock()
	defer a.outgoingMu.Unlock()
	now := time.Now()
	// A concurrent miss may have published its choice while we sampled.
	if entry, ok := a.outgoing[key]; ok && now.Before(entry.expire) {
		return entry.ip, nil
	}
	if len(a.outgoing) >= maxOutgoingCacheItems {
		for existingKey, existing := range a.outgoing {
			if !now.Before(existing.expire) {
				delete(a.outgoing, existingKey)
			}
		}
	}
	if len(a.outgoing) >= maxOutgoingCacheItems {
		for existingKey := range a.outgoing {
			delete(a.outgoing, existingKey)
			break
		}
	}
	a.outgoing[key] = outgoingEntry{ip: ip, expire: now.Add(rotation)}
	return ip, nil
}

func (a *APIAuth) authenticateResultNoCache(ctx context.Context, req Request) (Result, error) {
	params := url.Values{
		"user":        {req.User},
		"pass":        {req.Pass},
		"ip":          {req.SrcIP},
		"client_addr": {req.ClientAddr},
		"local_addr":  {req.LocalAddr},
		"target":      {req.Target},
		"service":     {req.Service},
		"sps":         {"0"},
	}
	if req.SPS {
		params.Set("sps", "1")
	}
	u, err := url.Parse(a.rawURL)
	if err != nil {
		// url.Parse includes the input, and sometimes parts of it in its cause.
		return Result{}, &url.Error{Op: "parse auth api", Err: errors.New("invalid URL")}
	}
	if u.Scheme == "" || u.Host == "" {
		return Result{}, errors.New("auth api URL: absolute HTTP(S) URL required")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return Result{}, errors.New("auth api URL: unsupported scheme")
	}
	query := u.Query()
	for key, values := range params {
		query.Del(key)
		for _, value := range values {
			query.Add(key, value)
		}
	}
	u.RawQuery = query.Encode()
	u.Fragment = ""
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	credentials := u.User
	u.User = nil
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Result{}, &url.Error{Op: "build auth api request", Err: errors.New("invalid URL")}
	}
	if credentials != nil {
		password, _ := credentials.Password()
		httpReq.SetBasicAuth(credentials.Username(), password)
	}
	// Inspect the configured endpoint's first response. Following or even
	// parsing Location would let a redirect substitute a different decision.
	resp, err := a.transport.RoundTrip(httpReq)
	if err != nil {
		return Result{}, fmt.Errorf("auth api: %w", &url.Error{Op: "Get", URL: u.Scheme + "://" + u.Host, Err: err})
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return Result{}, nil
	}
	result := resultFromHeaders(resp.Header)
	result.OK = true
	return result, nil
}

func (a *APIAuth) getCached(key [sha256.Size]byte) (cacheEntry, uint64, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.cache[key]
	if ok && !time.Now().Before(entry.expire) {
		delete(a.cache, key)
		ok = false
	}
	return entry, a.cacheGeneration, ok
}

func (a *APIAuth) setCached(key [sha256.Size]byte, generation uint64, req Request, result Result, err error) {
	ttl := a.failCache
	if err == nil && result.OK {
		ttl = a.successCache
	}
	if ttl <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if generation != a.cacheGeneration {
		return
	}
	now := time.Now()
	if len(a.cache) >= maxAuthCacheEntries {
		for existingKey, existing := range a.cache {
			if !now.Before(existing.expire) {
				delete(a.cache, existingKey)
			}
		}
	}
	if len(a.cache) >= maxAuthCacheEntries {
		for existingKey := range a.cache {
			delete(a.cache, existingKey)
			break
		}
	}
	a.cache[key] = cacheEntry{result: result, err: err, expire: now.Add(ttl), user: req.User, srcIP: req.SrcIP}
}

func authCacheKey(req Request) [sha256.Size]byte {
	client := req.ClientAddr
	if host, _, err := net.SplitHostPort(client); err == nil {
		client = host
	}
	// Only the ephemeral peer port changes on a normal reconnect. Length
	// prefixes preserve credential octets, including non-UTF-8 SOCKS input.
	var data []byte
	for _, field := range [...]string{req.User, req.Pass, req.SrcIP, client, req.LocalAddr, req.Target, req.Service} {
		data = binary.AppendUvarint(data, uint64(len(field)))
		data = append(data, field...)
	}
	if req.SPS {
		data = append(data, 1)
	}
	return sha256.Sum256(data)
}

func (a *APIAuth) InvalidateCache(user, srcIP string) {
	if user == "" && srcIP == "" {
		return
	}
	a.mu.Lock()
	// A callback already in flight may still return an earlier policy.
	a.cacheGeneration++
	for key, entry := range a.cache {
		if (user != "" && entry.user == user) || (srcIP != "" && normalizeIP(entry.srcIP) == normalizeIP(srcIP)) {
			delete(a.cache, key)
		}
	}
	a.mu.Unlock()
}

func (a *APIAuth) Close() error {
	if a != nil && a.transport != nil {
		a.transport.CloseIdleConnections()
	}
	return nil
}

func AuthenticateResult(a Authenticator, user, pass, srcIP string) (Result, error) {
	return AuthenticateRequest(a, Request{User: user, Pass: pass, SrcIP: srcIP})
}

func AuthenticateRequest(a Authenticator, req Request) (Result, error) {
	if a == nil {
		return Result{OK: true}, nil
	}
	if ra, ok := a.(RequestAuthenticator); ok {
		return ra.AuthenticateRequest(req)
	}
	if ra, ok := a.(ResultAuthenticator); ok {
		return ra.AuthenticateResult(req.User, req.Pass, req.SrcIP)
	}
	ok, err := a.Authenticate(req.User, req.Pass, req.SrcIP)
	return Result{OK: ok}, err
}

// AuthenticateSOCKS reports a SOCKS handshake or UDP association with no target.
func AuthenticateSOCKS(a Authenticator, conn net.Conn, req Request, apiConfigured bool, handshakeTimeout time.Duration) (Result, error) {
	req.Service = "socks"
	req.Target = ""
	return AuthenticateConn(a, conn, req, apiConfigured, handshakeTimeout)
}

// AuthenticateConn is called after the client has supplied its complete request
// or credentials. The API has its own timeout. An HTTP/2 stream would close
// permanently if the client I/O deadline expired while waiting for the API.
func AuthenticateConn(a Authenticator, conn net.Conn, req Request, apiConfigured bool, handshakeTimeout time.Duration) (Result, error) {
	req.ClientAddr = conn.RemoteAddr().String()
	req.LocalAddr = conn.LocalAddr().String()
	req.SrcIP, _, _ = net.SplitHostPort(req.ClientAddr)
	if !apiConfigured {
		return AuthenticateRequest(a, req)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return Result{}, err
	}
	result, err := AuthenticateRequest(a, req)
	if deadlineErr := conn.SetDeadline(time.Now().Add(handshakeTimeout)); deadlineErr != nil {
		return Result{}, errors.Join(err, deadlineErr)
	}
	return result, err
}

func resultFromHeaders(h http.Header) Result {
	return Result{
		UserConns:     parseIntHeader(h, "userconns"),
		IPConns:       parseIntHeader(h, "ipconns"),
		UserRate:      parseIntHeader(h, "userrate"),
		IPRate:        parseIntHeader(h, "iprate"),
		UserTotalRate: parseIntHeader(h, "userTotalRate"),
		IPTotalRate:   parseIntHeader(h, "ipTotalRate"),
		PortTotalRate: parseIntHeader(h, "portTotalRate"),
		UserQPS:       parseIntHeader(h, "userqps"),
		IPQPS:         parseIntHeader(h, "ipqps"),
		Upstream:      firstHeader(h, "upstream"),
		Outgoing:      firstHeader(h, "outgoing"),
		RotationTime:  parseSecondHeader(h, "RotationTime"),
	}
}

func selectOutgoingIP(raw string) (string, error) {
	parts := splitOutgoingSpec(raw)
	if len(parts) == 0 {
		return "", nil
	}
	start, err := randomIndex(len(parts))
	if err != nil {
		return "", err
	}
	var lastErr error
	for i := 0; i < len(parts); i++ {
		part := parts[(start+i)%len(parts)]
		ip, err := selectOutgoingItem(part)
		if err == nil && ip != "" {
			return ip, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", nil
}

func splitOutgoingSpec(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field != "" {
			out = append(out, field)
		}
	}
	return out
}

func selectOutgoingItem(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.Contains(raw, "/") {
		return randomCIDRIP(raw)
	}
	if left, right, ok := strings.Cut(raw, "-"); ok {
		return randomRangeIP(left, right)
	}
	ip := parseOutgoingIP(raw)
	if ip == nil {
		return "", fmt.Errorf("invalid outgoing IP %q", raw)
	}
	return ip.String(), nil
}

func randomCIDRIP(raw string) (string, error) {
	_, network, err := net.ParseCIDR(strings.Trim(raw, "[]"))
	if err != nil {
		return "", err
	}
	ones, bits := network.Mask.Size()
	if ones < 0 {
		return "", fmt.Errorf("invalid CIDR %q", raw)
	}
	baseIP, bits, err := normalizeIPBits(network.IP, bits)
	if err != nil {
		return "", err
	}
	base := new(big.Int).SetBytes(baseIP)
	space := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))
	offset, err := randInt(space)
	if err != nil {
		return "", err
	}
	return intToIP(new(big.Int).Add(base, offset), bits).String(), nil
}

func randomRangeIP(left, right string) (string, error) {
	startIP := parseOutgoingIP(left)
	endIP := parseOutgoingIP(right)
	if startIP == nil || endIP == nil {
		return "", fmt.Errorf("invalid outgoing IP range %q-%q", left, right)
	}
	startBytes, bits, err := normalizeIPBits(startIP, 0)
	if err != nil {
		return "", err
	}
	endBytes, endBits, err := normalizeIPBits(endIP, bits)
	if err != nil {
		return "", err
	}
	if bits != endBits {
		return "", fmt.Errorf("mixed IP families in outgoing range")
	}
	start := new(big.Int).SetBytes(startBytes)
	end := new(big.Int).SetBytes(endBytes)
	if start.Cmp(end) > 0 {
		return "", fmt.Errorf("invalid outgoing IP range: start after end")
	}
	span := new(big.Int).Sub(end, start)
	span.Add(span, big.NewInt(1))
	offset, err := randInt(span)
	if err != nil {
		return "", err
	}
	return intToIP(new(big.Int).Add(start, offset), bits).String(), nil
}

func parseOutgoingIP(raw string) net.IP {
	return net.ParseIP(strings.Trim(strings.TrimSpace(raw), "[]"))
}

func normalizeIPBits(ip net.IP, preferredBits int) ([]byte, int, error) {
	if preferredBits == 32 || preferredBits == 0 {
		if v4 := ip.To4(); v4 != nil {
			return v4, 32, nil
		}
	}
	if preferredBits == 128 || preferredBits == 0 {
		if v6 := ip.To16(); v6 != nil {
			return v6, 128, nil
		}
	}
	return nil, 0, fmt.Errorf("invalid IP")
}

func intToIP(n *big.Int, bits int) net.IP {
	size := bits / 8
	out := make([]byte, size)
	b := n.Bytes()
	copy(out[size-len(b):], b)
	return net.IP(out)
}

func randomIndex(n int) (int, error) {
	if n <= 0 {
		return 0, nil
	}
	v, err := randInt(big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func randInt(max *big.Int) (*big.Int, error) {
	if max.Sign() <= 0 {
		return big.NewInt(0), nil
	}
	return rand.Int(rand.Reader, max)
}

func firstHeader(h http.Header, name string) string {
	for _, key := range []string{name, "X-Proxy-" + name, "X-Proxy-" + strings.ToTitle(name)} {
		if v := strings.TrimSpace(h.Get(key)); v != "" {
			return v
		}
	}
	return ""
}

func parseIntHeader(h http.Header, name string) int64 {
	v := firstHeader(h, name)
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func parseSecondHeader(h http.Header, name string) time.Duration {
	v := firstHeader(h, name)
	if v == "" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || n > math.MaxInt64/int64(time.Second) {
		return 0
	}
	return time.Duration(n) * time.Second
}

// Chain returns the first non-nil authenticator from the list,
// or nil if all are nil (meaning no auth required).
func Chain(file *FileAuth, static *StaticAuth, api *APIAuth) Authenticator {
	if api != nil {
		return api
	}
	if file != nil {
		return file
	}
	if static != nil && len(static.users) > 0 {
		return static
	}
	return nil
}

// CheckProxyBasicAuth accepts an absent field only when credentials are optional.
// A mandatory API needs both fields. Local user rules can specify an empty password.
func CheckProxyBasicAuth(fields []string, required, apiConfigured bool) (user, pass string, ok bool) {
	if len(fields) == 0 {
		return "", "", !required
	}
	if len(fields) != 1 {
		return "", "", false
	}
	user, pass, ok = ParseBasicAuth(fields[0])
	if !ok || required && (user == "" || apiConfigured && pass == "") {
		return "", "", false
	}
	return user, pass, true
}

// ParseBasicAuth extracts user:pass from a Proxy-Authorization or Authorization header value.
func ParseBasicAuth(header string) (user, pass string, ok bool) {
	header = strings.Trim(header, " \t")
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Basic") || strings.ContainsAny(encoded, "\r\n") {
		return "", "", false
	}
	encoded = strings.TrimLeft(encoded, " ")
	encoding := base64.StdEncoding
	if !strings.Contains(encoded, "=") {
		encoding = base64.RawStdEncoding
	}
	decoded, err := encoding.DecodeString(encoded)
	if err != nil || bytes.ContainsFunc(decoded, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", false
	}
	return user, pass, true
}
