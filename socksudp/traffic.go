package socksudp

import (
	"context"
	"net"
	"time"

	"goproxy/utils"
)

// Traffic configures reports for the outbound sockets used by an association.
type Traffic struct {
	URL, ProxyURL, Service, Username, Mode string
	Interval                              time.Duration
	FastGlobal                            bool
	SniffEnabled                          bool
}

type packetTrafficKey struct{}

type packetTraffic struct {
	cfg     Traffic
	report  utils.TrafficReport
	counter *utils.TrafficCounter
	sent    int64
}

// Begin records the actual client socket and target for one datagram. The
// caller finishes the report after writing the reply, including on failures.
func (t Traffic) Begin(ctx context.Context, client, local net.Addr, target string) (context.Context, func(int)) {
	if t.URL == "" {
		return ctx, func(int) {}
	}
	p := &packetTraffic{cfg: t, report: utils.TrafficReport{
		URL: t.URL, ProxyURL: t.ProxyURL, Service: t.Service, Username: t.Username,
		ClientAddr: client.String(), ServerAddr: local.String(), TargetAddr: target, SniffEnabled: t.SniffEnabled,
	}}
	return context.WithValue(ctx, packetTrafficKey{}, p), p.finish
}

// TrackOutbound starts a separate report when routing falls back to a parent.
func TrackOutbound(ctx context.Context, conn net.Conn, upstream string) {
	p, _ := ctx.Value(packetTrafficKey{}).(*packetTraffic)
	if p == nil {
		return
	}
	p.finish(0)
	p.report.OutLocalAddr = conn.LocalAddr().String()
	p.report.OutRemoteAddr = conn.RemoteAddr().String()
	p.report.Upstream = upstream
	p.counter = utils.NewTrafficCounter(p.report, p.cfg.Mode, p.cfg.Interval, p.cfg.FastGlobal)
	p.sent = 0
}

func CountUpload(ctx context.Context, n int) {
	if p, _ := ctx.Value(packetTrafficKey{}).(*packetTraffic); p != nil && p.counter != nil {
		p.sent += int64(n)
		p.counter.Add(int64(n))
	}
}

func (p *packetTraffic) finish(delivered int) {
	if p.counter != nil {
		p.counter.Add(int64(delivered))
		p.counter.Finish(p.sent + int64(delivered))
		p.counter = nil
	}
}
