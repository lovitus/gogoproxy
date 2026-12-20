package utils

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ControlConn struct {
	ID     string `json:"id"`
	Client string `json:"client"`
	Server string `json:"server"`
	User   string `json:"user"`
}

type registeredConn struct {
	ControlConn
	conn   net.Conn
	cancel context.CancelFunc
	ip     string
}

type ControlManager struct {
	rawURL     string
	sleep      time.Duration
	client     *http.Client
	gzip       bool
	invalidate func(user, ip string)

	mu        sync.RWMutex
	conns     map[string]registeredConn
	startOnce sync.Once
	workers   sync.WaitGroup
}

func (m *ControlManager) SetInvalidator(fn func(user, ip string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.invalidate = fn
	m.mu.Unlock()
}

func NewControlManager(rawURL string, sleep time.Duration) *ControlManager {
	return NewControlManagerProxy(rawURL, sleep, "")
}

func NewControlManagerProxy(rawURL string, sleep time.Duration, proxyURL string) *ControlManager {
	return NewControlManagerProxyGzip(rawURL, sleep, proxyURL, false)
}

func NewControlManagerProxyGzip(rawURL string, sleep time.Duration, proxyURL string, gzipPost bool) *ControlManager {
	if rawURL == "" {
		return nil
	}
	if sleep <= 0 {
		sleep = 30 * time.Second
	}
	return &ControlManager{
		rawURL: rawURL,
		sleep:  sleep,
		client: NewHTTPClient(10*time.Second, proxyURL),
		gzip:   gzipPost,
		conns:  make(map[string]registeredConn),
	}
}

func (m *ControlManager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.startOnce.Do(func() {
		ticker := time.NewTicker(m.sleep)
		m.workers.Add(1)
		go func() {
			defer m.workers.Done()
			defer m.client.CloseIdleConnections()
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					m.check(ctx)
				}
			}
		}()
	})
}

// Wait joins the control loop after the service cancels its context.
func (m *ControlManager) Wait() {
	if m != nil {
		m.workers.Wait()
	}
}

func (m *ControlManager) Register(conn net.Conn, user string) (id string, unregister func()) {
	return m.register(conn, user, nil)
}

// RegisterContext lets a control decision interrupt the registered request's
// upstream reads, dials and bandwidth waits as well as its client socket.
func (m *ControlManager) RegisterContext(ctx context.Context, conn net.Conn, user string) (context.Context, func()) {
	if m == nil {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	_, unregister := m.register(conn, user, cancel)
	return ctx, func() {
		unregister()
		cancel()
	}
}

func (m *ControlManager) register(conn net.Conn, user string, cancel context.CancelFunc) (id string, unregister func()) {
	if m == nil || conn == nil {
		return "", func() {}
	}
	clientAddr := conn.RemoteAddr()
	localAddr := conn.LocalAddr()
	if clientAddr == nil || localAddr == nil {
		return "", func() {}
	}
	client := clientAddr.String()
	ip, _, err := net.SplitHostPort(client)
	if err != nil {
		ip = client
	}
	c := registeredConn{
		ControlConn: ControlConn{Client: client, Server: localAddr.String(), User: user},
		conn:        conn,
		cancel:      cancel,
		ip:          ip,
	}
	m.mu.Lock()
	for {
		id = randomID()
		if _, exists := m.conns[id]; !exists {
			break
		}
	}
	c.ID = id
	m.conns[id] = c
	m.mu.Unlock()
	return id, func() {
		m.mu.Lock()
		delete(m.conns, id)
		m.mu.Unlock()
	}
}

func (m *ControlManager) Snapshot() []ControlConn {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ControlConn, 0, len(m.conns))
	for _, c := range m.conns {
		out = append(out, c.ControlConn)
	}
	return out
}

func (m *ControlManager) check(ctx context.Context) {
	snapshot := m.snapshotInternal()
	if len(snapshot) == 0 {
		return
	}
	form := url.Values{}
	form.Set("user", strings.Join(uniqueField(snapshot, func(c registeredConn) string { return c.User }), ","))
	form.Set("ip", strings.Join(uniqueField(snapshot, func(c registeredConn) string { return c.ip }), ","))
	connsJSON, _ := json.Marshal(snapshot)
	form.Set("conns", string(connsJSON))

	body := []byte(form.Encode())
	var reader *bytes.Reader
	if m.gzip {
		var compressed bytes.Buffer
		zw := gzip.NewWriter(&compressed)
		if _, err := zw.Write(body); err != nil {
			zw.Close()
			return
		}
		if err := zw.Close(); err != nil {
			return
		}
		reader = bytes.NewReader(compressed.Bytes())
	} else {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.rawURL, reader)
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if m.gzip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return
	}
	var decision struct {
		User  string   `json:"user"`
		IP    string   `json:"ip"`
		Conns []string `json:"conns"`
	}
	const maxControlResponseSize = 1 << 20
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, maxControlResponseSize+1))
	if err != nil || len(responseBody) > maxControlResponseSize {
		return
	}
	if err := json.Unmarshal(responseBody, &decision); err != nil {
		return
	}
	m.closeMatching(snapshot, decision.User, decision.IP, decision.Conns)
}

func (m *ControlManager) snapshotInternal() []registeredConn {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]registeredConn, 0, len(m.conns))
	for _, c := range m.conns {
		out = append(out, c)
	}
	return out
}

func (m *ControlManager) closeMatching(reported []registeredConn, users, ips string, ids []string) {
	var userSet, ipSet map[string]bool
	var toClose []registeredConn
	m.mu.RLock()
	if len(ids) > 0 {
		idSet := splitSet(ids)
		userSet, ipSet = make(map[string]bool), make(map[string]bool)
		for _, c := range reported {
			if !idSet[c.ID] {
				continue
			}
			// A reported connection can retire while the controller prepares its reply.
			if c.User != "" {
				userSet[c.User] = true
			} else {
				ipSet[c.ip] = true
			}
			if live, ok := m.conns[c.ID]; ok {
				toClose = append(toClose, live)
			}
		}
	} else {
		userSet, ipSet = splitCSVSet(users), splitCSVSet(ips)
		for _, reportedConn := range reported {
			if !userSet[reportedConn.User] && !ipSet[reportedConn.ip] {
				continue
			}
			// Apply user/IP revocations to the same snapshot that the
			// controller evaluated. A connection registered while the
			// request was in flight needs its own control decision.
			if live, ok := m.conns[reportedConn.ID]; ok {
				toClose = append(toClose, live)
			}
		}
	}
	invalidate := m.invalidate
	m.mu.RUnlock()
	// A client can reconnect as soon as it sees EOF on the old connection.
	if invalidate != nil {
		for user := range userSet {
			invalidate(user, "")
		}
		for ip := range ipSet {
			invalidate("", ip)
		}
	}
	for _, c := range toClose {
		if c.cancel != nil {
			c.cancel()
		}
	}
	for _, c := range toClose {
		_ = c.conn.Close()
	}
}

func uniqueField(conns []registeredConn, pick func(registeredConn) string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, c := range conns {
		v := pick(c)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func splitSet(values []string) map[string]bool {
	out := make(map[string]bool)
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			out[v] = true
		}
	}
	return out
}

func splitCSVSet(value string) map[string]bool {
	if value == "" {
		return map[string]bool{}
	}
	return splitSet(strings.Split(value, ","))
}

func randomID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		n := fallbackID.Add(1)
		return hex.EncodeToString([]byte(time.Now().Format("150405.000000000"))) + "-" + strconv.FormatUint(n, 16)
	}
	return hex.EncodeToString(b[:])
}

var fallbackID atomic.Uint64
