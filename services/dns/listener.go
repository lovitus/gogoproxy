package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/net/netutil"
	"goproxy/utils"
)

const maxConcurrentDNSQueries = 256

type dnsListener struct {
	*dnsPacketConn
	tcp net.Listener
}

func (l *dnsListener) Close() error {
	return errors.Join(l.tcp.Close(), l.dnsPacketConn.Close())
}

func listenDNS(ctx context.Context, address string) (*dnsListener, error) {
	var config net.ListenConfig
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		tcp, err := config.Listen(ctx, "tcp", address)
		if err != nil {
			return nil, err
		}
		// Bind both transports to the same resolved IP, zone and port. A port
		// assigned by the TCP kernel may already be in use by a UDP listener.
		packet, err := config.ListenPacket(ctx, "udp", tcp.Addr().String())
		if err != nil {
			_ = tcp.Close()
			if (port == "0" || port == "") && errors.Is(err, syscall.EADDRINUSE) && attempt < 7 {
				continue
			}
			return nil, err
		}
		udp, err := newDNSPacketConn(packet.(*net.UDPConn))
		if err != nil {
			_ = packet.Close()
			_ = tcp.Close()
			return nil, fmt.Errorf("configure DNS UDP listener: %w", err)
		}
		return &dnsListener{udp, netutil.LimitListener(tcp, maxConcurrentDNSQueries)}, nil
	}
}

func (s *Service) serveTCP(ctx context.Context, listener net.Listener) {
	for {
		raw, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				utils.Warn("dns accept: %v", err)
			}
			return
		}
		if !s.ipFilt.Allow(raw.RemoteAddr().String()) {
			_ = raw.Close()
			continue
		}
		s.workers.Go(func() { s.serveTCPConn(ctx, raw) })
	}
}

func (s *Service) serveTCPConn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	stream := &mdns.Conn{Conn: raw}
	for ctx.Err() == nil {
		if err := raw.SetReadDeadline(time.Now().Add(s.cfg.Timeout)); err != nil {
			return
		}
		query, err := stream.ReadMsgHeader(nil)
		if err != nil {
			return
		}
		select {
		case s.querySlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		reply, err := s.forwardQuery(ctx, query)
		<-s.querySlots
		if err != nil {
			if ctx.Err() == nil {
				utils.Warn("dns forward: %v", err)
			}
			continue
		}
		if reply == nil {
			continue
		}
		if err := raw.SetWriteDeadline(time.Now().Add(s.cfg.Timeout)); err != nil {
			return
		}
		if _, err := stream.Write(reply); err != nil {
			return
		}
	}
}
