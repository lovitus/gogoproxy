package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func ValidateTrafficMode(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "normal", "fast":
		return nil
	default:
		return fmt.Errorf("invalid traffic mode %q (want normal or fast)", mode)
	}
}

// TrafficReport describes one completed proxied connection.
type TrafficReport struct {
	URL           string
	Service       string
	Username      string
	ClientAddr    string
	ServerAddr    string
	TargetAddr    string
	OutLocalAddr  string
	OutRemoteAddr string
	Upstream      string
	SniffDomain   string
	SniffEnabled  bool
	ProxyURL      string
	Bytes         int64
}

type TrafficCounter struct {
	report   TrafficReport
	mode     string
	interval time.Duration
	batcher  *globalTrafficBatcher
	bytes    int64
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
}

func NewTrafficCounter(report TrafficReport, mode string, interval time.Duration, fastGlobal bool) *TrafficCounter {
	c := &TrafficCounter{
		report:   report,
		mode:     strings.ToLower(strings.TrimSpace(mode)),
		interval: interval,
	}
	if c.interval <= 0 {
		c.interval = 5 * time.Second
	}
	if c.mode == "fast" && c.report.URL != "" {
		if fastGlobal {
			c.batcher = registerGlobalCounter(c)
		} else {
			c.stop, c.done = make(chan struct{}), make(chan struct{})
			go c.loop()
		}
	}
	return c
}

func (c *TrafficCounter) Add(n int64) {
	if c == nil || n <= 0 || c.report.URL == "" || c.mode != "fast" {
		return
	}
	atomic.AddInt64(&c.bytes, n)
}

func (c *TrafficCounter) Finish(total int64) {
	if c == nil || c.report.URL == "" {
		return
	}
	c.once.Do(func() {
		if c.mode != "fast" {
			report := c.report
			report.Bytes = total
			ReportTraffic(context.Background(), report)
			return
		}
		if c.batcher != nil {
			c.batcher.finish(c)
			return
		}
		close(c.stop)
		<-c.done
		c.flush()
	})
}

func (c *TrafficCounter) loop() {
	ticker := time.NewTicker(c.interval)
	defer func() {
		ticker.Stop()
		close(c.done)
	}()
	for {
		select {
		case <-ticker.C:
			c.flush()
		case <-c.stop:
			return
		}
	}
}

func (c *TrafficCounter) flush() {
	n := atomic.SwapInt64(&c.bytes, 0)
	if n <= 0 {
		return
	}
	report := c.report
	report.Bytes = n
	ReportTraffic(context.Background(), report)
}

// ReportTraffic sends a best-effort GET report compatible with goproxy's
// documented traffic-url callback. Non-204 responses are logged as warnings.
func ReportTraffic(ctx context.Context, r TrafficReport) {
	if r.URL == "" {
		return
	}
	if r.Bytes < 0 {
		r.Bytes = 0
	}
	values := r.values()
	reqURL := r.URL
	if u, err := url.Parse(reqURL); err == nil {
		q := u.Query()
		for k, vs := range values {
			q[k] = vs
		}
		u.RawQuery = q.Encode()
		reqURL = u.String()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		Warn("invalid traffic report URL")
		return
	}
	client := NewHTTPClient(5*time.Second, r.ProxyURL)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		Warn("traffic report: %v", callbackTransportError(err))
		return
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		Warn("traffic report status: %d", resp.StatusCode)
	}
}

func (r TrafficReport) values() url.Values {
	values := url.Values{
		"id":              {r.Service},
		"username":        {r.Username},
		"client_addr":     {r.ClientAddr},
		"server_addr":     {r.ServerAddr},
		"target_addr":     {r.TargetAddr},
		"out_local_addr":  {r.OutLocalAddr},
		"out_remote_addr": {r.OutRemoteAddr},
		"upstream":        {r.Upstream},
		"bytes":           {strconv.FormatInt(r.Bytes, 10)},
	}
	if r.SniffEnabled || r.SniffDomain != "" {
		values.Set("sniff_domain", r.SniffDomain)
	}
	return values
}

func (r TrafficReport) object() map[string]any {
	fields := map[string]any{
		"id":              r.Service,
		"username":        r.Username,
		"client_addr":     r.ClientAddr,
		"server_addr":     r.ServerAddr,
		"target_addr":     r.TargetAddr,
		"out_local_addr":  r.OutLocalAddr,
		"out_remote_addr": r.OutRemoteAddr,
		"upstream":        r.Upstream,
		"bytes":           r.Bytes,
	}
	if r.SniffEnabled || r.SniffDomain != "" {
		fields["sniff_domain"] = r.SniffDomain
	}
	return fields
}

type queuedReport struct {
	report   TrafficReport
	failures int
}

type globalTrafficBatcher struct {
	key      trafficEndpoint
	interval time.Duration
	timer    *time.Timer
	active   map[*TrafficCounter]struct{}
	finished []queuedReport
	flushing bool
	backoff  time.Duration
	dropped  int
	send     sync.Mutex
	client   *http.Client
}

type trafficEndpoint struct {
	url      string
	proxyURL string
}

const (
	maxGlobalTrafficBatch = 4096
	maxQueuedReports      = 2 * maxGlobalTrafficBatch
	maxReportAttempts     = 3
)

var globalTraffic struct {
	sync.Mutex
	batchers map[trafficEndpoint]*globalTrafficBatcher
}

func registerGlobalCounter(c *TrafficCounter) *globalTrafficBatcher {
	key := trafficEndpoint{c.report.URL, c.report.ProxyURL}
	globalTraffic.Lock()
	defer globalTraffic.Unlock()
	if globalTraffic.batchers == nil {
		globalTraffic.batchers = make(map[trafficEndpoint]*globalTrafficBatcher)
	}
	b := globalTraffic.batchers[key]
	if b == nil {
		b = &globalTrafficBatcher{
			key: key, interval: c.interval, active: make(map[*TrafficCounter]struct{}),
			client: NewHTTPClient(5*time.Second, key.proxyURL),
		}
		globalTraffic.batchers[key] = b
		b.timer = time.AfterFunc(b.interval, b.flush)
	} else if c.interval < b.interval {
		b.interval = c.interval
		if b.backoff == 0 && !b.flushing {
			b.timer.Reset(c.interval)
		}
	}
	b.active[c] = struct{}{}
	return b
}

func (b *globalTrafficBatcher) finish(c *TrafficCounter) {
	globalTraffic.Lock()
	delete(b.active, c)
	if n := atomic.SwapInt64(&c.bytes, 0); n > 0 {
		report := c.report
		report.Bytes = n
		b.enqueue(queuedReport{report: report})
		if len(b.finished) == maxGlobalTrafficBatch && !b.flushing && b.backoff == 0 {
			b.timer.Reset(0)
		}
	}
	globalTraffic.Unlock()
}

// Caller holds globalTraffic. Never wait for the receiver on a proxy connection.
func (b *globalTrafficBatcher) enqueue(item queuedReport) {
	if len(b.finished) >= maxQueuedReports {
		b.dropped++
		return
	}
	b.finished = append(b.finished, item)
}

// FlushGlobalTraffic joins an in-flight callback and sends outstanding deltas
// after the service has joined its connection handlers.
func FlushGlobalTraffic(rawURL, proxyURL string) {
	globalTraffic.Lock()
	b := globalTraffic.batchers[trafficEndpoint{rawURL, proxyURL}]
	globalTraffic.Unlock()
	if b != nil {
		b.flush()
	}
}

func (b *globalTrafficBatcher) flush() {
	b.send.Lock()
	defer b.send.Unlock()
	globalTraffic.Lock()
	if globalTraffic.batchers[b.key] != b {
		globalTraffic.Unlock()
		return
	}
	b.flushing = true
	batch := b.finished
	b.finished = nil
	for c := range b.active {
		if len(batch) == maxQueuedReports {
			break // Leave unsampled bytes on the live counter.
		}
		if n := atomic.SwapInt64(&c.bytes, 0); n > 0 {
			report := c.report
			report.Bytes = n
			batch = append(batch, queuedReport{report: report})
		}
	}
	globalTraffic.Unlock()

	failed := false
	for len(batch) > 0 {
		size := min(len(batch), maxGlobalTrafficBatch)
		if b.post(batch[:size]) {
			batch = batch[size:]
			continue
		}
		failed = true
		// Put unattempted records ahead of retries so a bad batch cannot
		// permanently starve later reports. Concurrent completions stay queued.
		globalTraffic.Lock()
		for _, item := range batch[size:] {
			b.enqueue(item)
		}
		for _, item := range batch[:size] {
			item.failures++
			if item.failures >= maxReportAttempts {
				b.dropped++
			} else {
				b.enqueue(item)
			}
		}
		globalTraffic.Unlock()
		break
	}

	globalTraffic.Lock()
	b.flushing = false
	dropped := b.dropped
	b.dropped = 0
	if failed {
		b.backoff = min(time.Minute, max(time.Second, b.interval, 2*b.backoff))
	} else {
		b.backoff = 0
	}
	if len(b.active) == 0 && len(b.finished) == 0 {
		b.timer.Stop()
		delete(globalTraffic.batchers, b.key)
		b.client.CloseIdleConnections()
	} else {
		b.timer.Reset(max(b.interval, b.backoff))
	}
	globalTraffic.Unlock()
	if dropped != 0 {
		Warn("traffic queue capacity or retry limit reached: dropped %d reports", dropped)
	}
}

func (b *globalTrafficBatcher) post(batch []queuedReport) bool {
	body := make([]map[string]any, 0, len(batch))
	for _, r := range batch {
		body = append(body, r.report.object())
	}
	data, err := json.Marshal(body)
	if err != nil {
		Warn("traffic batch marshal: %v", err)
		return false
	}
	req, err := http.NewRequest(http.MethodPost, b.key.url, bytes.NewReader(data))
	if err != nil {
		Warn("invalid traffic report URL")
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		Warn("traffic report: %v", callbackTransportError(err))
		return false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		Warn("traffic report status: %d", resp.StatusCode)
		return false
	}
	return true
}

func ConnAddr(c net.Conn, local bool) string {
	if c == nil {
		return ""
	}
	if local {
		if addr := c.LocalAddr(); addr != nil {
			return addr.String()
		}
		return ""
	}
	if addr := c.RemoteAddr(); addr != nil {
		return addr.String()
	}
	return ""
}
