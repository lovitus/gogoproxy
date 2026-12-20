package filter

import (
	"context"
	"net"
	"sync"
	"time"

	"goproxy/utils"

	"github.com/sagernet/sing/common/cache"
)

const observationLifetime = 30 * time.Minute

type routeKey struct{ host, outgoing string }

type hostProbe struct {
	target, outgoing string
	mu               sync.Mutex
	used, checked    time.Time
	success, failure int
}

// Reachability tracks TCP reachability for destinations requested through a
// service. Ports share a host decision on the same outgoing interface.
type Reachability struct {
	hosts             *cache.LruCache[routeKey, *hostProbe]
	interval, timeout time.Duration
}

func NewReachability(interval, timeout time.Duration) *Reachability {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Reachability{
		hosts: cache.New(cache.WithSize[routeKey, *hostProbe](4096),
			cache.WithAge[routeKey, *hostProbe](int64(observationLifetime/time.Second)),
			cache.WithUpdateAgeOnGet[routeKey, *hostProbe]()),
		interval: interval, timeout: timeout,
	}
}

func (r *Reachability) Decide(target, outgoing string) Decision {
	return r.DecideContext(context.Background(), target, outgoing, nil)
}

// Resolve a newly registered probe once. The parent CONNECT retains the
// requested authority, and background checks use the address registered here.
func (r *Reachability) DecideContext(ctx context.Context, target, outgoing string, resolver *utils.DNSResolver) Decision {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return DecisionProxy
	}
	now := time.Now()
	key := routeKey{normalizeDomain(host), outgoing}
	entry, known := r.hosts.Load(key)
	if !known {
		addr := target
		if resolver != nil {
			resolved, err := resolver.ResolveAddrFromTimeout(ctx, target, outgoing, r.timeout)
			if ctx.Err() != nil {
				return DecisionProxy
			}
			if err == nil {
				addr = resolved
			}
		}
		entry, known = r.hosts.LoadOrStore(key, func() *hostProbe {
			return &hostProbe{target: addr, outgoing: outgoing, used: now}
		})
	}
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.used = now
	// v15.2 sends the first connection upstream. A registered host with a
	// recent successful observation is eligible for a direct connection.
	// Expired observations must fail closed until a new probe confirms them.
	if !known || now.Sub(entry.checked) >= observationLifetime || entry.failure >= entry.success {
		return DecisionProxy
	}
	return DecisionDirect
}

func (r *Reachability) RunTCP(ctx context.Context) {
	r.Run(ctx, func(ctx context.Context, addr, outgoing string) (net.Conn, error) {
		return utils.DialTCPFrom(ctx, addr, outgoing, r.timeout)
	})
}

func (r *Reachability) Run(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error)) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			var due []*hostProbe
			r.hosts.Range(func(_ routeKey, h *hostProbe) {
				h.mu.Lock()
				defer h.mu.Unlock()
				stable := h.success >= 5 && h.success > h.failure && now.Sub(h.checked) < observationLifetime
				if !stable && now.Sub(h.used) < observationLifetime {
					due = append(due, h)
				}
			})
			r.check(ctx, due, dial)
		}
	}
}

func (r *Reachability) check(ctx context.Context, due []*hostProbe, dial func(context.Context, string, string) (net.Conn, error)) {
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 8)
	for _, h := range due {
		select {
		case <-ctx.Done():
			return
		case slots <- struct{}{}:
		}
		workers.Go(func() {
			defer func() { <-slots }()
			probeCtx, cancel := context.WithTimeout(ctx, r.timeout)
			defer cancel()
			conn, err := dial(probeCtx, h.target, h.outgoing)
			if err == nil {
				_ = conn.Close()
			}
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			h.mu.Lock()
			defer h.mu.Unlock()
			if now.Sub(h.checked) >= observationLifetime {
				h.success, h.failure = 0, 0
			}
			if err == nil {
				h.success++
			} else {
				h.failure++
			}
			h.checked = now
		})
	}
}
