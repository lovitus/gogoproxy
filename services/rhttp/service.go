// Package rhttp implements the TOML-driven HTTP/HTTPS reverse proxy mode.
package rhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"

	"goproxy/filter"
	"goproxy/lb"
	"goproxy/utils"
)

type Config struct {
	ConfigFile   string
	LocalAddrs   []string
	CertFile     string
	KeyFile      string
	CertBytes    []byte
	KeyBytes     []byte
	Backends     []string
	Timeout      time.Duration
	IPAllowFile  string
	IPDenyFile   string
	Rewrites     []string
	LBMethod     string
	LBTimeout    time.Duration
	LBRetryTime  time.Duration
	LBOnlyHA     bool
	LBHashTarget bool
}

type tomlConfig struct {
	Hosts []tomlHost `toml:"host"`
}

type tomlHost struct {
	Bind      string   `toml:"bind"`
	TLSCert   string   `toml:"tlscert"`
	TLSKey    string   `toml:"tlskey"`
	Target    string   `toml:"target"`
	Upstream  string   `toml:"upstream"`
	Forbidden []string `toml:"403"`
	TimeoutMS int      `toml:"timeout"`
	BindAlias []string `toml:"bind-alias"`
	BindPath  []string `toml:"bind-path"`
}

type route struct {
	scheme       string
	bindHost     string
	target       *url.URL
	upstreams    []string
	forbidden    []*regexp.Regexp
	requiredPath []string
	aliases      map[string]bool
	certificate  *tls.Certificate
	timeout      time.Duration
	balancer     *lb.Balancer
	transport    *http.Transport
	cliBackends  bool
}

type Service struct {
	lifecycle sync.Mutex
	stopped   bool
	workers   sync.WaitGroup
	listeners []net.Listener
	cfg       Config
	ipFilt    *filter.IPFilter
	routes    []*route
	srvs      []*http.Server
	cancel    context.CancelFunc
	rewrite   []rewriteRule
}

type rewriteRule struct {
	from string
	to   string
}

func New(cfg Config) (*Service, error) {
	if !lb.ValidMethod(lb.Method(cfg.LBMethod)) {
		return nil, fmt.Errorf("invalid load-balance method %q", cfg.LBMethod)
	}
	s := &Service{
		cfg:    cfg,
		ipFilt: filter.NewIPFilter(cfg.IPAllowFile, cfg.IPDenyFile),
	}
	ready := false
	defer func() {
		if !ready {
			for _, r := range s.routes {
				r.balancer.Close()
			}
		}
	}()
	for _, spec := range cfg.Rewrites {
		parts := strings.SplitN(spec, "=", 2)
		if len(parts) == 2 {
			s.rewrite = append(s.rewrite, rewriteRule{from: parts[0], to: parts[1]})
		}
	}
	if cfg.ConfigFile != "" {
		if err := s.loadTOML(cfg.ConfigFile); err != nil {
			return nil, err
		}
	} else {
		if len(cfg.Backends) == 0 {
			return nil, fmt.Errorf("rhttp: at least one backend or -c config file required")
		}
		if err := s.addCLIBackendRoutes(cfg); err != nil {
			return nil, err
		}
	}
	if len(s.routes) == 0 {
		return nil, fmt.Errorf("rhttp: no routes configured")
	}
	ready = true
	return s, nil
}

func (s *Service) loadTOML(path string) error {
	var cfg tomlConfig
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return fmt.Errorf("rhttp toml: %w", err)
	}
	for i, h := range cfg.Hosts {
		if err := s.addHost(h); err != nil {
			return fmt.Errorf("rhttp host[%d]: %w", i, err)
		}
	}
	return nil
}

func (s *Service) addCLIBackendRoutes(cfg Config) error {
	scheme := "http"
	if cfg.CertFile != "" || len(cfg.CertBytes) != 0 {
		scheme = "https"
	}
	var binds, backends []string
	for _, addr := range cfg.LocalAddrs {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("rhttp listen address: %w", err)
		}
		binds = append(binds, (&url.URL{Scheme: scheme, Host: addr}).String())
	}
	for _, raw := range cfg.Backends {
		u, err := parseBackendURL(raw)
		if err != nil {
			return err
		}
		backends = append(backends, u.String())
	}
	err := s.addHost(tomlHost{
		Bind: strings.Join(binds, " "), Target: cfg.Backends[0], Upstream: strings.Join(backends, " "),
		TLSCert: cfg.CertFile, TLSKey: cfg.KeyFile,
	})
	if err != nil {
		return err
	}
	for _, r := range s.routes {
		r.cliBackends = true
		r.transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return nil
}

func parseBackendURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("rhttp backend requires an HTTP(S) URL with a host")
	}
	return u, nil
}

func (s *Service) addHost(h tomlHost) error {
	target, err := parseBackendURL(h.Target)
	if err != nil {
		return err
	}
	upstreams := strings.Fields(h.Upstream)
	if len(upstreams) == 0 {
		upstreams = []string{normalizeHost(target.Host, target.Scheme)}
	}
	var forbidden []*regexp.Regexp
	for _, pattern := range h.Forbidden {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("403 pattern %q: %w", pattern, err)
		}
		forbidden = append(forbidden, re)
	}
	aliasByBind, err := parseBindAliases(h.BindAlias)
	if err != nil {
		return err
	}
	for _, rawBind := range strings.Fields(h.Bind) {
		bindURL, err := parseBindURL(rawBind)
		if err != nil {
			return err
		}
		r := &route{
			scheme:       bindURL.Scheme,
			bindHost:     bindURL.Host,
			target:       cloneURL(target),
			upstreams:    append([]string(nil), upstreams...),
			forbidden:    forbidden,
			requiredPath: append([]string(nil), h.BindPath...),
			aliases:      make(map[string]bool),
			timeout:      time.Duration(h.TimeoutMS) * time.Millisecond,
		}
		for _, alias := range aliasByBind[bindURL.String()] {
			host, port, err := net.SplitHostPort(alias)
			if err != nil || host == "" || port == "" {
				utils.Warn("rhttp: ignoring bind-alias without a host and port")
				continue
			}
			r.aliases[alias] = true
		}
		// A later declaration replaces the complete virtual host, including
		// its access rules. An earlier alias still names that binding.
		s.routes = slices.DeleteFunc(s.routes, func(previous *route) bool {
			if previous.scheme != r.scheme {
				return false
			}
			if previous.bindHost == r.bindHost {
				utils.Warn("rhttp: replacing duplicate binding %s://%s", r.scheme, r.bindHost)
				maps.Copy(r.aliases, previous.aliases)
				previous.balancer.Close()
				return true
			}
			for alias := range r.aliases {
				delete(previous.aliases, alias)
			}
			return false
		})
		if r.scheme == "https" {
			r.certificate, err = s.bindCertificate(r, h.TLSCert, h.TLSKey)
			if err != nil {
				return err
			}
		}
		if r.timeout <= 0 {
			r.timeout = s.cfg.Timeout
		}
		if r.timeout <= 0 {
			r.timeout = 30 * time.Second
		}
		r.transport = &http.Transport{
			DisableCompression:    true,
			DialContext:           (&net.Dialer{Timeout: r.timeout}).DialContext,
			TLSHandshakeTimeout:   r.timeout,
			ResponseHeaderTimeout: r.timeout,
			IdleConnTimeout:       90 * time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, ServerName: target.Hostname()},
		}
		method := lb.Method(s.cfg.LBMethod)
		if method == "" {
			method = lb.RoundRobin
		}
		r.balancer = lb.NewWithProbe(r.upstreams, method, s.cfg.LBHashTarget, s.cfg.LBOnlyHA,
			s.cfg.LBRetryTime, s.cfg.LBTimeout, lb.ProbeRoute{InitiallyHealthy: true})
		s.routes = append(s.routes, r)
	}
	return nil
}

func (s *Service) bindCertificate(r *route, certFile, keyFile string) (*tls.Certificate, error) {
	useDefault := certFile == "default"
	if useDefault {
		certFile = s.cfg.CertFile
		keyFile = s.cfg.KeyFile
	}
	if certFile == "" {
		certFile = s.cfg.CertFile
	}
	if keyFile == "" {
		keyFile = s.cfg.KeyFile
	}
	if useDefault && certFile == "" && keyFile == "" && s.cfg.CertBytes == nil && s.cfg.KeyBytes == nil {
		return generateDefaultCertificate(r)
	}
	cert, err := s.loadCertificate(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, fmt.Errorf("https bind %s requires tlscert/tlskey", r.bindHost)
	}
	return cert, nil
}

func (s *Service) loadCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	var certBytes, keyBytes []byte
	if certFile == s.cfg.CertFile {
		certBytes = s.cfg.CertBytes
	}
	if keyFile == s.cfg.KeyFile {
		keyBytes = s.cfg.KeyBytes
	}
	if certBytes == nil && keyBytes == nil && certFile == "" && keyFile == "" {
		return nil, nil
	}
	cert, err := utils.LoadCertificatePair(certFile, keyFile, certBytes, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("load rhttp certificate: %w", err)
	}
	return &cert, nil
}

func (s *Service) Start(ctx context.Context) (startErr error) {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.cancel != nil || s.stopped {
		return fmt.Errorf("rhttp service already started or stopped")
	}
	defer func() {
		if startErr != nil {
			s.stopLocked()
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	headerTimeout := s.cfg.Timeout
	if headerTimeout <= 0 {
		headerTimeout = 30 * time.Second
	}
	for _, addr := range s.listenAddrs() {
		routes, err := s.routesForListener(addr)
		if err != nil {
			return err
		}
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("rhttp listen %s: %w", addr, err)
		}
		if routes[0].scheme == "https" {
			ln = tls.NewListener(ln, listenerTLSConfig(routes))
		}
		hosts := routesByHost(routes)
		s.listeners = append(s.listeners, ln)
		s.srvs = append(s.srvs, &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				s.serveHTTP(hosts, w, req)
			}),
			ReadHeaderTimeout: headerTimeout, IdleTimeout: 90 * time.Second,
			BaseContext: func(net.Listener) context.Context { return ctx },
		})
	}
	for i, ln := range s.listeners {
		utils.Info("rhttp listening on %s", ln.Addr())
		s.workers.Add(1)
		go func(l net.Listener, srv *http.Server) {
			defer s.workers.Done()
			if err := srv.Serve(l); err != nil && err != http.ErrServerClosed && ctx.Err() == nil {
				utils.Warn("rhttp serve: %v", err)
			}
		}(ln, s.srvs[i])
	}
	context.AfterFunc(ctx, s.Stop)
	return nil
}

func (s *Service) Stop() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	s.stopLocked()
}

func (s *Service) stopLocked() {
	if s.stopped {
		return
	}
	s.stopped = true
	if s.cancel != nil {
		s.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range s.srvs {
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.workers.Wait()
	for _, route := range s.routes {
		route.balancer.Close()
		route.transport.CloseIdleConnections()
	}
}

func (s *Service) serveHTTP(hosts map[string]*route, w http.ResponseWriter, req *http.Request) {
	if !s.ipFilt.Allow(req.RemoteAddr) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	for part := range strings.SplitSeq(req.URL.Path, "/") {
		if part == "." || part == ".." {
			http.Error(w, "Invalid path", http.StatusBadRequest)
			return
		}
	}
	r := hosts[canonicalAuthority(req.Host)]
	if r == nil {
		r = hosts[""] // CLI -b accepts requests for any authority.
	}
	if r == nil || (len(r.requiredPath) != 0 && !hasAnyPrefix(req.URL.Path, r.requiredPath)) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "<h1>Bad Request</h1>")
		return
	}
	for _, re := range r.forbidden {
		if re.MatchString(req.URL.Path) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<h1>Forbidden</h1>")
			return
		}
	}
	for _, rw := range s.rewrite {
		if strings.HasPrefix(req.URL.Path, rw.from) {
			replacePathPrefix(req.URL, rw.from, rw.to)
			break
		}
	}
	selected := r.balancer.Select(req.RemoteAddr, req.Host+req.URL.RequestURI())
	if selected == nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	selected.AddConn(1)
	defer selected.AddConn(-1)
	proxy := r.proxy(selected)
	proxy.ServeHTTP(w, req)
}

func routesByHost(routes []*route) map[string]*route {
	hosts := make(map[string]*route, len(routes))
	for _, r := range routes {
		hosts[canonicalAuthority(r.bindHost)] = r
		if r.cliBackends {
			hosts[""] = r
		}
	}
	for _, r := range routes {
		for alias := range r.aliases {
			hosts[canonicalAuthority(alias)] = r
		}
	}
	return hosts
}

func (r *route) proxy(selected *lb.Upstream) *httputil.ReverseProxy {
	target := cloneURL(r.target)
	targetHost := target.Host
	if r.cliBackends {
		// The CLI accepted these URLs before constructing the balancer.
		target, _ = url.Parse(selected.Addr)
		targetHost = target.Host
	} else {
		target.Host = selected.Addr
	}
	p := &httputil.ReverseProxy{Transport: r.transport}
	p.Rewrite = func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		pr.SetXForwarded()
		pr.Out.Host = targetHost
	}
	p.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		if req.Context().Err() != nil {
			return
		}
		selected.SetAlive(false)
		utils.Warn("rhttp backend error: %v", err)
		w.WriteHeader(http.StatusBadGateway)
	}
	started := time.Now()
	p.ModifyResponse = func(_ *http.Response) error {
		selected.Observe(time.Since(started), true)
		return nil
	}
	return p
}

// from is a prefix of the decoded path. Find the same boundary in the wire
// spelling so an escaped slash or percent in the suffix stays intact.
func replacePathPrefix(u *url.URL, from, to string) {
	escaped := u.EscapedPath()
	cut := 0
	for i := 0; i < len(from); i++ {
		if escaped[cut] == '%' {
			cut += 3
		} else {
			cut++
		}
	}
	u.Path = to + u.Path[len(from):]
	u.RawPath = (&url.URL{Path: to}).EscapedPath() + escaped[cut:]
}

func (s *Service) listenAddrs() []string {
	seen := make(map[string]struct{})
	var addrs []string
	for _, addr := range s.cfg.LocalAddrs {
		if addr == "" {
			continue
		}
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) != 0 {
		return addrs
	}
	wild := make(map[string]bool)
	for _, r := range s.routes {
		host, port, _ := net.SplitHostPort(listenAddrForRoute(r))
		if host == "" {
			wild[port] = true
		}
	}
	for _, r := range s.routes {
		addr := listenAddrForRoute(r)
		host, port, _ := net.SplitHostPort(addr)
		if host != "" && wild[port] {
			continue
		}
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

func (s *Service) routesForListener(addr string) ([]*route, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var routes []*route
	for _, r := range s.routes {
		rh, rp, _ := net.SplitHostPort(listenAddrForRoute(r))
		if rp != port || rh != "" && host != "" && rh != host {
			continue
		}
		routes = append(routes, r)
	}
	if len(routes) == 0 {
		// An explicit -p can expose the configured virtual hosts on another port.
		routes = s.routes
	}
	for _, r := range routes[1:] {
		if r.scheme != routes[0].scheme {
			return nil, fmt.Errorf("rhttp: conflicting HTTP and HTTPS bindings on %s", addr)
		}
	}
	return routes, nil
}

func listenerTLSConfig(routes []*route) *tls.Config {
	byHost := make(map[string]*tls.Certificate)
	for _, r := range routes {
		host, _, _ := net.SplitHostPort(normalizeHost(r.bindHost, r.scheme))
		byHost[host] = r.certificate
	}
	for _, r := range routes {
		for alias := range r.aliases {
			host, _, _ := net.SplitHostPort(alias)
			byHost[strings.ToLower(host)] = r.certificate
		}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert := byHost[strings.ToLower(hello.ServerName)]; cert != nil {
				return cert, nil
			}
			return routes[0].certificate, nil
		},
	}
}

func parseBindURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("rhttp bind requires a listener URL without credentials, query or fragment")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported bind scheme %q", u.Scheme)
	}
	// The port default belongs to the listening socket, and a bind URL's path
	// is not a selector.
	u.Path, u.RawPath = "", ""
	u.Host = canonicalAuthority(u.Host)
	return u, nil
}

func parseBindAliases(values []string) (map[string][]string, error) {
	out := make(map[string][]string)
	for _, value := range values {
		fields := strings.Fields(value)
		if len(fields) < 2 {
			return nil, fmt.Errorf("rhttp: bind-alias requires a binding URL and at least one alias")
		}
		bind, err := parseBindURL(fields[0])
		if err != nil {
			return nil, fmt.Errorf("rhttp bind-alias: %w", err)
		}
		key := bind.String()
		out[key] = append(out[key], fields[1:]...)
	}
	return out, nil
}

func normalizeHost(host, scheme string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return strings.ToLower(host)
	}
	port := "80"
	if scheme == "https" {
		port = "443"
	}
	return strings.ToLower(net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), port))
}

// Host names are case-insensitive on the wire. Keep the port as part of the
// authority because rhttp uses it to distinguish virtual bindings, while
// canonicalizing only the host component used for route lookup.
func canonicalAuthority(raw string) string {
	raw = strings.TrimSpace(raw)
	if host, port, err := net.SplitHostPort(raw); err == nil {
		return net.JoinHostPort(canonicalHostName(host), port)
	}
	return canonicalHostName(strings.Trim(raw, "[]"))
}

func canonicalHostName(host string) string {
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return strings.ToLower(host)
}

func listenAddrForRoute(r *route) string {
	addr := normalizeHost(r.bindHost, r.scheme)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	ip, err := netip.ParseAddr(host)
	if !strings.EqualFold(host, "localhost") && (err != nil || ip.IsUnspecified()) {
		host = ""
	}
	return net.JoinHostPort(host, port)
}

func hasAnyPrefix(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func generateDefaultCertificate(r *route) (*tls.Certificate, error) {
	host, _, _ := net.SplitHostPort(normalizeHost(r.bindHost, r.scheme))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	addName := func(name string) {
		if ip := net.ParseIP(name); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if name != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, name)
		}
	}
	addName(host)
	for alias := range r.aliases {
		name, _, _ := net.SplitHostPort(alias)
		addName(name)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

func cloneURL(u *url.URL) *url.URL {
	v := *u
	return &v
}
