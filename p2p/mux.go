package p2p

import (
	"context"
	"crypto/aes"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"goproxy/utils"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/crypto/pbkdf2"
)

const kcpKeySalt = "snail007-goproxy"

// MuxKey uses operator-provided material for the AES-128 direct transport.
func MuxKey(passphrase, file string) ([aes.BlockSize]byte, error) {
	if file != "" {
		key, err := utils.ReadFileLimit(file, aes.BlockSize)
		if err != nil {
			return [aes.BlockSize]byte{}, err
		}
		if len(key) != aes.BlockSize {
			return [aes.BlockSize]byte{}, errors.New("P2P key file must contain exactly 16 bytes")
		}
		return [aes.BlockSize]byte(key), nil
	}
	if passphrase == "" {
		passphrase = "default"
	}
	return [aes.BlockSize]byte(pbkdf2.Key([]byte(passphrase), []byte(kcpKeySalt), 4096, aes.BlockSize, sha1.New)), nil
}

func mappedEndpoint(address string) (netip.AddrPort, error) {
	peer, err := netip.ParseAddrPort(address)
	ip := peer.Addr().Unmap()
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || peer.Port() == 0 {
		return netip.AddrPort{}, errors.New("expected a numeric unicast IPv4 address and UDP port")
	}
	return netip.AddrPortFrom(ip, peer.Port()), nil
}

const muxPunch = "punching"
const punchInterval = 200 * time.Millisecond

// Each request uses the punch socket. Ignore unrelated datagrams, including
// control packets that do not match the current handshake.
func (p *Puncher) probe(ctx context.Context, peer netip.AddrPort, request, expected string, deadline time.Time) (string, error) {
	var buf [64]byte
	defer p.conn.SetDeadline(time.Time{})
	for ctx.Err() == nil && time.Now().Before(deadline) {
		until := time.Now().Add(punchInterval)
		if until.After(deadline) {
			until = deadline
		}
		if err := p.conn.SetDeadline(until); err != nil {
			return "", err
		}
		if _, err := p.conn.WriteToUDPAddrPort([]byte(request), peer); err != nil {
			return "", err
		}
		for time.Now().Before(until) {
			n, from, err := p.conn.ReadFromUDPAddrPort(buf[:])
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return "", err
			}
			if from == peer && n < len(buf) && (expected == "" || string(buf[:n]) == expected) {
				return string(buf[:n]), nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", os.ErrDeadlineExceeded
}

// MuxSession owns the KCP listener and the UDP socket borrowed by smux.
// Closing an application stream leaves that transport available to other streams.
type MuxSession struct {
	*smux.Session
	listener *kcp.Listener
	socket   *Puncher
	once     sync.Once
}

func (s *MuxSession) Close() error {
	s.once.Do(func() {
		_ = s.socket.Close()
		if s.Session != nil {
			_ = s.Session.Close()
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
	})
	return nil
}

// OpenMuxSession takes ownership of the socket. Only the first stream
// exchanges ping/pong; v15.2 carries later streams on the same session.
func (p *Puncher) OpenMuxSession(parent context.Context, address string, key [aes.BlockSize]byte, dial bool, timeout time.Duration) (_ *MuxSession, _ *smux.Stream, err error) {
	if p == nil || p.conn == nil {
		return nil, nil, net.ErrClosed
	}
	owned := &MuxSession{socket: p}
	defer func() {
		if err != nil {
			_ = owned.Close()
		}
	}()
	peer, err := mappedEndpoint(address)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	var punches sync.WaitGroup
	defer func() {
		cancel()
		punches.Wait()
	}()
	stop := context.AfterFunc(ctx, func() { _ = p.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if _, err := p.probe(ctx, peer, muxPunch, muxPunch, deadline); err != nil {
		return nil, nil, fmt.Errorf("UDP punch: %w", err)
	}
	if _, err := p.conn.WriteToUDPAddrPort([]byte(muxPunch), peer); err != nil {
		return nil, nil, err
	}
	// Receiving a punch confirms only the inbound path. The peer may still
	// be waiting for ours. Keep its discovery socket informed until smux
	// confirms that both peers have switched to KCP.
	if err := p.conn.SetWriteDeadline(deadline); err != nil {
		return nil, nil, err
	}
	punches.Go(func() {
		ticker := time.NewTicker(punchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := p.conn.WriteToUDPAddrPort([]byte(muxPunch), peer); err != nil {
					return
				}
			}
		}
	})
	block, err := kcp.NewAESBlockCrypt(key[:])
	if err != nil {
		return nil, nil, err
	}
	conn := &Conn{UDPConn: p.conn, remote: net.UDPAddrFromAddrPort(peer), mux: true}
	packets := filteredPacketConn{conn}
	var session *kcp.UDPSession
	if dial {
		session, err = kcp.NewConn2(conn.RemoteAddr(), block, 10, 3, packets)
	} else {
		owned.listener, err = kcp.ServeConn(block, 10, 3, packets)
		if err == nil {
			_ = owned.listener.SetDeadline(deadline)
			session, err = owned.listener.AcceptKCP()
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("direct KCP session: %w", err)
	}
	session.SetStreamMode(false)
	session.SetWriteDelay(false)
	session.SetNoDelay(1, 100, 3, 1)
	session.SetMtu(1024)
	session.SetWindowSize(2048, 2048)
	session.SetACKNoDelay(true)
	_ = session.SetDeadline(deadline)
	newSession := smux.Server
	if dial {
		newSession = smux.Client
	}
	owned.Session, err = newSession(session, smux.DefaultConfig())
	if err != nil {
		_ = session.Close()
		return nil, nil, err
	}
	_ = owned.SetDeadline(deadline)
	var stream *smux.Stream
	if dial {
		stream, err = owned.OpenStream()
	} else {
		stream, err = owned.AcceptStream()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("direct smux stream: %w", err)
	}
	_ = stream.SetDeadline(deadline)
	if err := confirmMuxStream(stream, dial); err != nil {
		return nil, nil, fmt.Errorf("direct stream handshake: %w", err)
	}
	if !stop() || ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	cancel()
	punches.Wait()
	if err := p.conn.SetWriteDeadline(time.Time{}); err != nil {
		return nil, nil, err
	}
	_ = session.SetDeadline(time.Time{})
	_ = owned.SetDeadline(time.Time{})
	_ = stream.SetDeadline(time.Time{})
	return owned, stream, nil
}

// OpenMuxStream retains the one-stream ownership contract for callers that
// do not keep a session pool.
func (p *Puncher) OpenMuxStream(ctx context.Context, address string, key [aes.BlockSize]byte, dial bool, timeout time.Duration) (net.Conn, error) {
	session, stream, err := p.OpenMuxSession(ctx, address, key, dial, timeout)
	if err != nil {
		return nil, err
	}
	return &oneMuxStream{Stream: stream, owner: session}, nil
}

type oneMuxStream struct {
	*smux.Stream
	owner *MuxSession
}

func (s *oneMuxStream) Close() error { return s.owner.Close() }

func confirmMuxStream(stream io.ReadWriter, dial bool) error {
	expected := "ping"
	if dial {
		expected = "pong"
		if err := utils.WriteFull(stream, []byte("ping")); err != nil {
			return err
		}
	}
	var token [4]byte
	if _, err := io.ReadFull(stream, token[:]); err != nil {
		return err
	}
	if string(token[:]) != expected {
		return errors.New("unexpected direct stream handshake message")
	}
	if !dial {
		return utils.WriteFull(stream, []byte("pong"))
	}
	return nil
}
