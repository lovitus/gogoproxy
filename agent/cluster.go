package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"goproxy/ss"
	"goproxy/utils"
)

func clusterEndpoint(address, password string, jumper *url.URL) (*url.URL, *http.Client, error) {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	u, urlErr := url.Parse("http://" + address)
	if err != nil || portErr != nil || n == 0 || host == "" || urlErr != nil ||
		u.User != nil || u.Host != address || u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, nil, errors.New("cluster address must be host:port")
	}
	cipher, err := ss.NewCipherSpec("chacha20", password)
	if err != nil {
		return nil, nil, err
	}
	var secureJumper bool
	if jumper != nil {
		secureJumper = jumper.Scheme == "https" || jumper.Scheme == "socks5s"
		if jumper.Scheme == "ss" {
			secret, _ := jumper.User.Password()
			spec, err := ss.NewCipherSpec(jumper.User.Username(), secret)
			if err != nil {
				return nil, nil, err
			}
			secureJumper = spec.AEAD != nil
		}
	}
	// The native stream cipher supplies no message authentication. A local
	// tunnel can terminate on the controller host. On other paths authenticate
	// the destination with TLS before transmitting any management traffic.
	localhost := strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
	dialAddress := address
	if secureJumper && localhost {
		// Resolve localhost on the authenticated jump host without letting
		// its DNS configuration redirect the native management connection.
		dialAddress = net.JoinHostPort("127.0.0.1", port)
	}
	localPath := (net.ParseIP(host).IsLoopback() || localhost && (jumper == nil || secureJumper)) &&
		(jumper == nil || secureJumper || net.ParseIP(jumper.Hostname()).IsLoopback())
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DisableKeepAlives = true
	tr.MaxResponseHeaderBytes = 1 << 20
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var conn net.Conn
		var err error
		if jumper != nil {
			conn, err = utils.DialJumper(ctx, dialAddress, jumper, 10*time.Second, "", nil)
		} else {
			conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}
		if err != nil {
			return nil, err
		}
		if !localPath {
			protected := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			if err := protected.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, fmt.Errorf("cluster TLS handshake: %w", err)
			}
			conn = protected
		} else if !secureJumper {
			peer, ok := conn.RemoteAddr().(*net.TCPAddr)
			if !ok || !peer.IP.IsLoopback() {
				conn.Close()
				return nil, errors.New("local cluster endpoint resolved outside loopback")
			}
		}
		wrapped, err := ss.WrapGoProxyStream(conn, cipher)
		if err != nil {
			conn.Close()
		}
		return wrapped, err
	}
	return u, &http.Client{
		Transport: tr, Timeout: time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type clusterService struct {
	ID       string `json:"service_id"`
	Args     string `json:"args"`
	Revision string `json:"update_time"`
}

type appliedService struct {
	revision string
	args     []string
	failure  string
}

func clusterArgs(line string) ([]string, error) {
	args, err := utils.ParseConfigArgs(strings.NewReader(line))
	if err != nil {
		return nil, err
	}
	if len(args) != 0 {
		program := strings.TrimPrefix(strings.TrimPrefix(args[0], "./"), `.\`)
		switch program {
		case "proxy", "proxy.exe", "proxy-noconsole.exe":
			args = args[1:]
		}
	}
	if err := validateServiceArgs(args); err != nil {
		return nil, err
	}
	return args, nil
}

// A successful service/list response is authoritative. Validate the complete
// snapshot before interpreting an absent ID as a removal.
func (s *Service) syncCluster(ctx context.Context, applied map[string]appliedService) error {
	var list struct {
		Services []clusterService `json:"services"`
	}
	if err := s.request(ctx, http.MethodGet, "/service/list", nil, &list); err != nil {
		return err
	}
	if list.Services == nil {
		return errors.New("cluster response is missing the services array")
	}
	desired := make(map[string]bool, len(list.Services))
	for _, svc := range list.Services {
		if svc.ID == "" || desired[svc.ID] || svc.Revision == "" || strings.TrimSpace(svc.Args) == "" {
			return errors.New("cluster returned an incomplete or duplicate service")
		}
		desired[svc.ID] = true
	}
	for id := range applied {
		if !desired[id] {
			s.mu.Lock()
			delete(s.clusterStatus, id)
			s.mu.Unlock()
			_ = s.stopProcess(id)
			delete(applied, id)
		}
	}
	for _, svc := range list.Services {
		if err := ctx.Err(); err != nil {
			return err
		}
		state := s.applyClusterService(ctx, svc, applied[svc.ID])
		applied[svc.ID] = state
		s.mu.Lock()
		s.clusterStatus[svc.ID] = state.failure
		s.mu.Unlock()
	}
	return nil
}

func (s *Service) applyClusterService(ctx context.Context, svc clusterService, old appliedService) appliedService {
	s.mu.Lock()
	running := s.procs[svc.ID] != nil
	s.mu.Unlock()
	if running && old.revision == svc.Revision {
		old.failure = ""
		return old
	}
	args, err := clusterArgs(svc.Args)
	if err == nil {
		// A planned stop must not look like a crash to a concurrent heartbeat.
		// A previous update error stays visible until the replacement is ready.
		s.mu.Lock()
		if old.failure == "" {
			delete(s.clusterStatus, svc.ID)
		}
		s.mu.Unlock()
		_ = s.stopProcess(svc.ID)
		err = s.startProcess(ctx, svc.ID, args)
		if err == nil {
			return appliedService{revision: svc.Revision, args: args}
		}
		if running && ctx.Err() == nil {
			if rollback := s.startProcess(ctx, svc.ID, old.args); rollback != nil {
				err = errors.Join(err, fmt.Errorf("restore previous service: %w", rollback))
			}
		}
	}
	old.failure = err.Error()
	return old
}

func (s *Service) clusterHeartbeat(ctx context.Context) error {
	// ProxyAdmin interprets an empty object as healthy. Only service failures
	// belong in the report, keyed by the panel's service_id.
	s.mu.Lock()
	failures := make(map[string]string)
	for id, failure := range s.clusterStatus {
		if failure != "" {
			failures[id] = failure
		} else if s.procs[id] == nil {
			failures[id] = "service exited"
		}
	}
	s.mu.Unlock()
	var reply struct{ Status string }
	if err := s.post(ctx, "/node/status", failures, &reply); err != nil {
		return err
	}
	if reply.Status != "ok" {
		return errors.New("cluster did not accept node status")
	}
	return nil
}

func (s *Service) clusterDelay(seconds, jitter int) time.Duration {
	if s.cfg.Interval > 0 {
		return s.cfg.Interval
	}
	return time.Duration(seconds+rand.IntN(jitter)) * time.Second
}

func (s *Service) runCluster(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			return
		case <-ready:
		}
		for ctx.Err() == nil {
			if err := s.clusterHeartbeat(ctx); err != nil && ctx.Err() == nil {
				utils.Warn("agent node status: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(s.clusterDelay(15, 10)):
			}
		}
	}()
	defer func() {
		cancel()
		<-done
	}()
	applied := make(map[string]appliedService)
	enrolled := false
	for ctx.Err() == nil {
		if !enrolled {
			var reply struct{ Status string }
			err := s.request(ctx, http.MethodGet, "/ping", nil, &reply)
			enrolled = err == nil && reply.Status == "ok"
			if enrolled {
				close(ready)
			} else if ctx.Err() == nil {
				if err == nil {
					err = errors.New("cluster has not registered this node")
				}
				utils.Warn("agent enrollment: %v", err)
			}
		}
		if enrolled {
			if err := s.syncCluster(ctx, applied); err != nil {
				if ctx.Err() == nil {
					utils.Warn("agent service list: %v", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.clusterDelay(30, 30)):
		}
	}
	return nil
}
