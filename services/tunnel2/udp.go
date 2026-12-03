package tunnel2

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"goproxy/utils"
)

const udpIdleTimeout = 2 * time.Minute

func writeDatagram(w io.Writer, source string, payload []byte, direct bool) error {
	if direct {
		return utils.WriteUDPFrame(w, payload)
	}
	return utils.WriteAddressedUDPFrame(w, source, payload, maxRegistration)
}

func readDatagram(r io.Reader, direct bool) (string, []byte, error) {
	if direct {
		body, err := utils.ReadUDPFrame(r)
		return "", body, err
	}
	return utils.ReadAddressedUDPFrame(r, maxRegistration)
}

func (s *Server) serveUDPRule(ctx context.Context, route utils.TunnelRoute, socket net.PacketConn) {
	ctx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var workers sync.WaitGroup
	flows := make(map[string]chan []byte)
	defer workers.Wait()
	defer cancel()
	buf := make([]byte, 65535)
	for {
		n, addr, err := socket.ReadFrom(buf)
		if err != nil {
			return
		}
		source := addr.String()
		if !s.ipFilt.Allow(source) {
			continue
		}
		mu.Lock()
		flow := flows[source]
		if flow == nil {
			if len(flows) >= 4096 {
				mu.Unlock()
				continue
			}
			flow = make(chan []byte, 32)
			flows[source] = flow
			workers.Add(1)
			go func() {
				defer workers.Done()
				s.relayUDPSource(ctx, socket, addr, route, flow)
				mu.Lock()
				delete(flows, source)
				mu.Unlock()
			}()
		}
		select {
		case flow <- bytes.Clone(buf[:n]):
		default:
		}
		mu.Unlock()
	}
}

func (s *Server) relayUDPSource(ctx context.Context, socket net.PacketConn, addr net.Addr, route utils.TunnelRoute, packets <-chan []byte) {
	var stream net.Conn
	var err error
	direct := false
	if s.p2pEnabled(route) {
		stream, err = s.openP2PConn(ctx, "udp", route)
		direct = err == nil
		if !direct && s.cfg.P2POnly {
			return
		}
	}
	if !direct {
		stream, err = s.openRequest(ctx, route, tunnel2Server, "udp:"+route.TargetAddr)
		if err != nil {
			return
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	source := addr.String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			// v15.2 sends replies to the source bound to this stream.
			_, body, err := readDatagram(stream, direct)
			if err != nil {
				return
			}
			if _, err := socket.WriteTo(body, addr); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = stream.Close()
		<-done
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case body := <-packets:
			_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			_ = stream.SetWriteDeadline(time.Now().Add(s.timeout()))
			if err := writeDatagram(stream, source, body, direct); err != nil {
				return
			}
		}
	}
}

// The normal server dedicates one stream to each external UDP source. Keep
// separate target sockets even when a peer sends several sources on a stream.
func (c *TClient) forwardUDP(ctx context.Context, stream net.Conn, targetAddr string, direct bool) {
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	var mu, writeMu sync.Mutex
	var workers sync.WaitGroup
	sockets := make(map[string]net.Conn)
	defer func() {
		_ = stream.Close()
		mu.Lock()
		for _, socket := range sockets {
			_ = socket.Close()
		}
		mu.Unlock()
		workers.Wait()
	}()
	dialer := net.Dialer{Timeout: c.timeout()}
	for {
		_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		source, payload, err := readDatagram(stream, direct)
		if err != nil {
			return
		}
		mu.Lock()
		socket := sockets[source]
		full := len(sockets) >= 1024
		mu.Unlock()
		if socket == nil {
			if full {
				return
			}
			socket, err = dialer.DialContext(ctx, "udp", targetAddr)
			if err != nil {
				return
			}
			mu.Lock()
			sockets[source] = socket
			mu.Unlock()
			workers.Add(1)
			go func(source string, socket net.Conn) {
				defer workers.Done()
				defer func() {
					mu.Lock()
					delete(sockets, source)
					mu.Unlock()
					_ = socket.Close()
				}()
				buf := make([]byte, 65535)
				for {
					_ = socket.SetReadDeadline(time.Now().Add(udpIdleTimeout))
					n, err := socket.Read(buf)
					if err != nil {
						return
					}
					_ = stream.SetReadDeadline(time.Now().Add(udpIdleTimeout))
					writeMu.Lock()
					_ = stream.SetWriteDeadline(time.Now().Add(c.timeout()))
					err = writeDatagram(stream, source, buf[:n], direct)
					writeMu.Unlock()
					if err != nil {
						_ = stream.Close()
						return
					}
				}
			}(source, socket)
		}
		_ = socket.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		_ = socket.SetWriteDeadline(time.Now().Add(c.timeout()))
		if _, err := socket.Write(payload); err != nil {
			return
		}
	}
}
