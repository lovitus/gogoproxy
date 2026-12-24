package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"goproxy/transport"
	"goproxy/utils"
)

const udpIdleTimeout = 2 * time.Minute

func (s *Server) serveUDPRule(ctx context.Context, pool *bridgePool, route utils.TunnelRoute, socket net.PacketConn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	flows := make(map[string]chan []byte)
	buffer := make([]byte, 65535)
	for {
		n, address, err := socket.ReadFrom(buffer)
		if err != nil {
			return
		}
		source := address.String()
		if !s.ipFilt.Allow(source) {
			continue
		}
		mu.Lock()
		packets := flows[source]
		if packets == nil {
			if len(flows) >= 4096 {
				mu.Unlock()
				continue
			}
			packets = make(chan []byte, 16)
			flows[source] = packets
			pool.workers.Go(func() {
				defer func() {
					mu.Lock()
					delete(flows, source)
					mu.Unlock()
				}()
				s.relayUDPSource(ctx, pool, route, socket, address, packets)
			})
		}
		select {
		case packets <- bytes.Clone(buffer[:n]):
		default:
		}
		mu.Unlock()
	}
}

func (s *Server) openUDPStream(ctx context.Context, pool *bridgePool, route utils.TunnelRoute) (net.Conn, error) {
	if s.p2pEnabled(route) {
		direct, err := s.openP2PConn(ctx, pool, "udp", route)
		if err == nil {
			if s.cfg.Compress {
				return transport.SnappyStream(direct), nil
			}
			return direct, nil
		}
		if s.cfg.P2POnly {
			return nil, err
		}
	}
	stream, err := pool.open(ctx)
	if err != nil {
		return nil, err
	}
	_ = stream.SetWriteDeadline(time.Now().Add(s.timeout()))
	if err := writeStreamHeader(stream, "udp", route.TargetAddr, pool.serverID); err != nil {
		_ = stream.Close()
		return nil, err
	}
	_ = stream.SetWriteDeadline(time.Time{})
	if s.cfg.Compress {
		return transport.SnappyStream(stream), nil
	}
	return stream, nil
}

func (s *Server) relayUDPSource(ctx context.Context, pool *bridgePool, route utils.TunnelRoute, socket net.PacketConn, address net.Addr, packets <-chan []byte) {
	stream, err := s.openUDPStream(ctx, pool, route)
	if err != nil {
		if ctx.Err() == nil {
			utils.Warn("tunnel UDP stream %s: %v", route.TargetAddr, err)
		}
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	source := address.String()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			from, response, err := readDatagram(stream)
			if err != nil || from != source {
				return
			}
			if _, err := socket.WriteTo(response, address); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = stream.Close()
		<-finished
	}()
	for {
		select {
		case packet := <-packets:
			_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			_ = stream.SetWriteDeadline(time.Now().Add(s.timeout()))
			if err := writeDatagram(stream, source, packet); err != nil {
				return
			}
		case <-finished:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) forwardUDP(ctx context.Context, stream net.Conn, reader io.Reader, targetAddr string) {
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	_ = stream.SetReadDeadline(time.Now().Add(c.timeout()))
	source, packet, err := readDatagram(reader)
	if err != nil {
		return
	}
	dialer := net.Dialer{Timeout: c.timeout()}
	target, err := dialer.DialContext(ctx, "udp", targetAddr)
	if err != nil {
		return
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer stream.Close()
		buffer := make([]byte, 65535)
		for {
			_ = target.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			n, err := target.Read(buffer)
			if err != nil {
				return
			}
			_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			_ = stream.SetWriteDeadline(time.Now().Add(c.timeout()))
			if err := writeDatagram(stream, source, buffer[:n]); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = target.Close()
		_ = stream.Close()
		<-finished
	}()
	for {
		_ = target.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		_ = target.SetWriteDeadline(time.Now().Add(c.timeout()))
		if _, err := target.Write(packet); err != nil {
			return
		}
		_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		var from string
		from, packet, err = readDatagram(reader)
		if err != nil || from != source {
			return
		}
	}
}
