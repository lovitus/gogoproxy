package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"goproxy/utils"
)

type Config struct {
	Key      string
	Cluster  string
	ID       string
	Jumper   string
	Interval time.Duration
}

type Service struct {
	cfg    Config
	client *http.Client
	base   *url.URL
	native bool

	mu            sync.Mutex
	procs         map[string]*managedProcess
	clusterStatus map[string]string
}

type managedProcess struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // published by closing done
}

type status struct {
	ID        string            `json:"id"`
	Hostname  string            `json:"hostname"`
	OS        string            `json:"os"`
	Arch      string            `json:"arch"`
	GoVersion string            `json:"go_version"`
	Procs     map[string]string `json:"procs"`
}

type action struct {
	ID   string   `json:"id"`
	Type string   `json:"type"`
	Name string   `json:"name"`
	Args []string `json:"args"`
}

type actionResult struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Status status `json:"status"`
}

func New(cfg Config) (*Service, error) {
	if cfg.Cluster == "" {
		return nil, fmt.Errorf("agent cluster address is required")
	}
	if cfg.Key == "" {
		return nil, fmt.Errorf("agent key is required")
	}
	var jumper *url.URL
	var err error
	if cfg.Jumper != "" {
		if cfg.ID == "" {
			return nil, errors.New("agent --jumper requires an explicit --id")
		}
		jumper, err = utils.ParseJumperURL(cfg.Jumper)
		if err != nil {
			return nil, err
		}
	}
	s := &Service{cfg: cfg, procs: make(map[string]*managedProcess)}
	base := cfg.Cluster
	if !strings.Contains(base, "://") {
		s.base, s.client, err = clusterEndpoint(base, cfg.Key, jumper)
		if err != nil {
			return nil, err
		}
		s.native = true
		s.clusterStatus = make(map[string]string)
		return s, nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid HTTP(S) agent endpoint")
	}
	loopback := net.ParseIP(u.Hostname()).IsLoopback() || strings.EqualFold(u.Hostname(), "localhost")
	if u.Scheme == "http" && (!loopback || cfg.Jumper != "") {
		return nil, errors.New("agent key requires HTTPS when connecting remotely or through a proxy")
	}
	if s.cfg.Interval <= 0 {
		s.cfg.Interval = 5 * time.Second
	}
	s.base = u
	s.client = utils.NewHTTPClient(30*time.Second, cfg.Jumper)
	return s, nil
}

func (s *Service) Run(ctx context.Context) error {
	defer s.client.CloseIdleConnections()
	defer s.stopAll()
	if s.native {
		return s.runCluster(ctx)
	}
	if err := s.post(ctx, "/agent/register", s.snapshot(), nil); err != nil {
		return err
	}
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	for {
		if err := s.poll(ctx); err != nil {
			utils.Warn("agent poll: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func (s *Service) poll(ctx context.Context) error {
	var actions []action
	if err := s.post(ctx, "/agent/poll", s.snapshot(), &actions); err != nil {
		return err
	}
	for _, act := range actions {
		res := actionResult{ID: act.ID, Status: s.snapshot()}
		if err := s.apply(ctx, act); err != nil {
			res.OK = false
			res.Error = err.Error()
		} else {
			res.OK = true
			res.Status = s.snapshot()
		}
		if err := s.post(ctx, "/agent/report", res, nil); err != nil {
			utils.Warn("agent report: %v", err)
		}
	}
	return nil
}

func (s *Service) apply(ctx context.Context, act action) error {
	kind := strings.ToLower(act.Type)
	if kind == "start" || kind == "restart" {
		if act.Name == "" || len(act.Args) == 0 {
			return errors.New("a service name and command are required")
		}
		if err := validateServiceArgs(act.Args); err != nil {
			return err
		}
	}
	switch kind {
	case "start":
		return s.startProcess(ctx, act.Name, act.Args)
	case "stop":
		return s.stopProcess(act.Name)
	case "restart":
		if err := s.stopProcess(act.Name); err != nil {
			return err
		}
		return s.startProcess(ctx, act.Name, act.Args)
	case "status", "":
		return nil
	default:
		return fmt.Errorf("unknown action type %q", act.Type)
	}
}

func validateServiceArgs(args []string) error {
	if len(args) != 0 {
		switch args[0] {
		case "http", "socks", "sps", "tcp", "udp", "dns", "rhttp", "bridge", "server", "client", "tbridge", "tserver", "tclient", "p2p", "tun":
			return nil
		}
	}
	return errors.New("agent actions must name a proxy service")
}

func (s *Service) startProcess(ctx context.Context, name string, args []string) error {
	if name == "" {
		return fmt.Errorf("action name is required")
	}
	replaced := append([]string(nil), args...)
	for i, arg := range replaced {
		if !s.native {
			replaced[i] = strings.ReplaceAll(arg, "{AGENT_ID}", s.cfg.ID)
		} else if replaced[0] == "client" && strings.Contains(arg, "{AGENT_ID}") {
			replaced[i] = strings.Replace(arg, "{AGENT_ID}", s.cfg.ID, 1)
			break
		}
	}
	childCtx, cancel := context.WithCancel(ctx)
	cmd, err := utils.ServiceCommand(childCtx, replaced)
	if err != nil {
		cancel()
		return err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		cancel()
		return err
	}
	defer reader.Close()
	cmd.Env = append(cmd.Env, utils.AgentReadyEnv+"=1")
	cmd.Stdout = writer
	cmd.Stderr = os.Stderr
	s.mu.Lock()
	if s.procs[name] != nil {
		s.mu.Unlock()
		writer.Close()
		cancel()
		return fmt.Errorf("process %q already running", name)
	}
	err = cmd.Start()
	writer.Close()
	if err != nil {
		s.mu.Unlock()
		cancel()
		return err
	}
	p := &managedProcess{cancel: cancel, done: make(chan struct{})}
	s.procs[name] = p
	s.mu.Unlock()
	go func() {
		p.err = cmd.Wait()
		cancel()
		s.mu.Lock()
		delete(s.procs, name)
		close(p.done)
		s.mu.Unlock()
	}()
	startCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	unblock := context.AfterFunc(startCtx, func() { _ = reader.Close() })
	var ready [1]byte
	_, err = io.ReadFull(reader, ready[:])
	unblock()
	if err == nil && ready[0] == utils.AgentReadyByte && startCtx.Err() == nil {
		return nil
	}
	cancel()
	<-p.done
	if err := startCtx.Err(); err != nil {
		return fmt.Errorf("service startup: %w", err)
	}
	if p.err != nil {
		return fmt.Errorf("service exited before startup: %w", p.err)
	}
	return errors.New("service exited without confirming startup")
}

func (s *Service) stopProcess(name string) error {
	s.mu.Lock()
	p := s.procs[name]
	s.mu.Unlock()
	if p == nil {
		return nil
	}
	p.cancel()
	<-p.done
	return nil
}

func (s *Service) stopAll() {
	s.mu.Lock()
	procs := make([]*managedProcess, 0, len(s.procs))
	for _, p := range s.procs {
		procs = append(procs, p)
	}
	s.mu.Unlock()
	for _, p := range procs {
		p.cancel()
	}
	for _, p := range procs {
		<-p.done
	}
}

func (s *Service) snapshot() status {
	host, _ := os.Hostname()
	st := status{
		ID:        s.cfg.ID,
		Hostname:  host,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		GoVersion: runtime.Version(),
		Procs:     make(map[string]string),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.procs {
		st.Procs[name] = "running"
	}
	return st
}

func (s *Service) post(ctx context.Context, path string, body any, out any) error {
	return s.request(ctx, http.MethodPost, path, body, out)
}

func (s *Service) request(ctx context.Context, method, path string, body, out any) error {
	endpoint := s.base.JoinPath(path)
	if s.native {
		endpoint.RawQuery = url.Values{"id": {s.cfg.ID}}.Encode()
	}
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !s.native {
		req.Header.Set("X-Proxy-Agent-Key", s.cfg.Key)
		if s.cfg.ID != "" {
			req.Header.Set("X-Proxy-Agent-ID", s.cfg.ID)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return fmt.Errorf("%s: %w", path, urlErr.Err)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || s.native && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", path, resp.StatusCode)
	}
	if out != nil {
		const maxResponseSize = 4 << 20
		responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
		if err != nil {
			return err
		}
		if len(responseBody) > maxResponseSize {
			return fmt.Errorf("agent response exceeds %d bytes", maxResponseSize)
		}
		if err := json.Unmarshal(responseBody, out); err != nil {
			return err
		}
	}
	return nil
}
