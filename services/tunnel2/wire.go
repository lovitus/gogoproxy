package tunnel2

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"goproxy/transport"
	"goproxy/utils"

	"github.com/hashicorp/yamux"
)

const (
	tunnel2Control byte = 1
	tunnel2Server  byte = 4
	tunnel2Client  byte = 5

	// The v15.2 tbridge first reads up to 1024 bytes from the yamux stream.
	maxRegistration = 1024
	// Both extensions are used only when local P2P is enabled.
	localP2PRequest byte = 0x80
	localP2PCapable byte = 0x81
)

type requestKey struct {
	key, id, serverID string
}

type registration struct {
	requestKey
	role   byte
	target string
}

func newTunnelID() (string, error) {
	var id [20]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func appendFields(packet []byte, fields ...string) ([]byte, error) {
	for _, field := range fields {
		if len(field) == 0 || len(field) > maxRegistration-len(packet)-8 {
			return nil, fmt.Errorf("invalid tunnel field length %d in registration", len(field))
		}
		packet = binary.LittleEndian.AppendUint64(packet, uint64(len(field)))
		packet = append(packet, field...)
	}
	return packet, nil
}

func readFields(r *io.LimitedReader, fields ...*string) error {
	var size [8]byte
	for _, field := range fields {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return err
		}
		n := binary.LittleEndian.Uint64(size[:])
		if n == 0 || n > uint64(r.N) {
			return fmt.Errorf("invalid tunnel field length %d", n)
		}
		value := make([]byte, int(n))
		if _, err := io.ReadFull(r, value); err != nil {
			return err
		}
		*field = string(value)
	}
	return nil
}

func (reg registration) packet(p2pCapable bool) ([]byte, error) {
	p := []byte{reg.role}
	switch reg.role {
	case tunnel2Control:
		p, err := appendFields(p, reg.key)
		if err == nil && p2pCapable {
			if len(p) == maxRegistration {
				return nil, fmt.Errorf("control registration exceeds %d bytes", maxRegistration)
			}
			p = append(p, localP2PCapable)
		}
		return p, err
	case tunnel2Server, localP2PRequest:
		return appendFields(p, reg.key, reg.id, reg.target, reg.serverID)
	case tunnel2Client:
		return appendFields(p, reg.key, reg.id, reg.serverID)
	default:
		return nil, fmt.Errorf("unknown tunnel role %d", reg.role)
	}
}

func readRegistration(reader io.Reader) (registration, error) {
	r := &io.LimitedReader{R: reader, N: maxRegistration}
	var role [1]byte
	if _, err := io.ReadFull(r, role[:]); err != nil {
		return registration{}, err
	}
	reg := registration{role: role[0]}
	var err error
	switch reg.role {
	case tunnel2Control:
		err = readFields(r, &reg.key)
	case tunnel2Server, localP2PRequest:
		err = readFields(r, &reg.key, &reg.id, &reg.target, &reg.serverID)
	case tunnel2Client:
		err = readFields(r, &reg.key, &reg.id, &reg.serverID)
	default:
		err = fmt.Errorf("unknown tunnel role %d", reg.role)
	}
	return reg, err
}

func readNotice(reader io.Reader, key string) (registration, error) {
	reg := registration{role: tunnel2Client, requestKey: requestKey{key: key}}
	err := readFields(&io.LimitedReader{R: reader, N: maxRegistration}, &reg.id, &reg.target, &reg.serverID)
	return reg, err
}

type tunnelStream struct {
	*yamux.Stream
	session *yamux.Session
	detach  func() bool
	reader  *bufio.Reader
}

// Each physical connection carries exactly one control or data stream.
func openTunnelStream(ctx context.Context, raw net.Conn, dial bool, timeout time.Duration) (*tunnelStream, error) {
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(timeout))
	config := yamux.DefaultConfig()
	config.AcceptBacklog = 256
	config.KeepAliveInterval = 9 * time.Second
	config.ConnectionWriteTimeout = 3 * time.Second
	config.MaxStreamWindowSize = 512 * 1024
	config.StreamOpenTimeout = timeout
	config.LogOutput = io.Discard
	newSession := yamux.Server
	if dial {
		newSession = yamux.Client
	}
	session, err := newSession(raw, config)
	if err != nil {
		stop()
		_ = raw.Close()
		return nil, err
	}
	var stream *yamux.Stream
	if dial {
		stream, err = session.OpenStream()
	} else {
		stream, err = session.AcceptStream()
	}
	if err != nil {
		stop()
		_ = session.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return &tunnelStream{Stream: stream, session: session, detach: stop, reader: bufio.NewReader(stream)}, nil
}

func (s *tunnelStream) Read(p []byte) (int, error) { return s.reader.Read(p) }

func (s *tunnelStream) CloseWrite() error { return s.Stream.Close() }

func (s *tunnelStream) Close() error {
	s.detach()
	return s.session.Close()
}

func dialRegistration(ctx context.Context, dialer transport.Dialer, addr string, timeout time.Duration, reg registration, capable bool) (*tunnelStream, error) {
	packet, err := reg.packet(capable)
	if err != nil {
		return nil, err
	}
	raw, err := dialer.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	s, err := openTunnelStream(ctx, raw, true, timeout)
	if err != nil {
		return nil, err
	}
	_ = s.SetWriteDeadline(time.Now().Add(timeout))
	if err := utils.WriteFull(s, packet); err != nil {
		_ = s.Close()
		return nil, err
	}
	_ = s.SetWriteDeadline(time.Time{})
	return s, nil
}

func relayTCP(ctx context.Context, a, b net.Conn) {
	closeBoth := func() {
		_ = a.Close()
		_ = b.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	defer closeBoth()
	copyTo := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if tunneled, ok := src.(*tunnelStream); ok && tunneled.session.IsClosed() {
			err = net.ErrClosed
		}
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
			if sender, ok := dst.(interface{ WaitForDelivery(context.Context) error }); ok {
				// Raw KCP has no FIN. Let the final payload reach the peer before teardown.
				_ = sender.WaitForDelivery(ctx)
			}
		}
		closeBoth()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyTo(b, a)
	}()
	copyTo(a, b)
	<-done
}
