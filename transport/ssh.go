package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"goproxy/utils"

	"github.com/sagernet/sing/common/bufio/deadline"
	"github.com/sagernet/sing/common/pipe"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const maxSSHConfigFileSize = 4 << 20

type sshDialer struct {
	cfg     *ssh.ClientConfig
	sshHost string
	timeout time.Duration
	base    Dialer
}

func newSSHDialer(opts Options, base Dialer) (Dialer, error) {
	sshHost, err := normalizeSSHHost(opts.SSHHost, opts.SSHPort)
	if err != nil {
		return nil, err
	}
	hostKeyCallback, err := sshHostKeyCallback(opts)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: opts.SSHUser, HostKeyCallback: hostKeyCallback}
	if opts.SSHKey != "" {
		keyBytes, err := utils.ReadFileLimit(opts.SSHKey, maxSSHConfigFileSize)
		if err != nil {
			return nil, fmt.Errorf("read ssh key: %w", err)
		}
		var signer ssh.Signer
		if opts.SSHKeyPassphrase == "" {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(opts.SSHKeyPassphrase))
		}
		if err != nil {
			return nil, fmt.Errorf("parse ssh key: %w", err)
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else if opts.SSHPass != "" {
		cfg.Auth = []ssh.AuthMethod{ssh.Password(opts.SSHPass)}
	}
	return &sshDialer{
		cfg: cfg, sshHost: sshHost, timeout: transportTimeout(opts.Timeout),
		base: base,
	}, nil
}

func (d *sshDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	rawConn, err := d.base.Dial(dialCtx, d.sshHost)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", d.sshHost, err)
	}
	handshakeBy, _ := dialCtx.Deadline()
	if err := rawConn.SetDeadline(handshakeBy); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake deadline: %w", err)
	}
	stopCancel := context.AfterFunc(dialCtx, func() { _ = rawConn.Close() })
	defer stopCancel()
	clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, d.sshHost, d.cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", d.sshHost, err)
	}
	if err := rawConn.SetDeadline(time.Time{}); err != nil {
		_ = clientConn.Close()
		return nil, fmt.Errorf("clear ssh handshake deadline: %w", err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	conn, err := client.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ssh forward %s: %w", addr, err)
	}
	if !stopCancel() {
		_ = rawConn.Close()
		return nil, dialCtx.Err()
	}
	writer, outgoing := net.Pipe()
	c := &sshConn{
		Conn: rawConn, reader: deadline.NewReader(conn), writer: writer,
		flushDeadline: pipe.MakeDeadline(), writeDone: make(chan struct{}),
	}
	go c.forwardWrites(outgoing, conn)
	return c, nil
}

func normalizeSSHHost(host, port string) (string, error) {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return "", fmt.Errorf("SSH host is required")
	}
	if existingHost, existingPort, err := net.SplitHostPort(host); err == nil {
		if port != "" && port != existingPort {
			return "", fmt.Errorf("SSH port is specified twice")
		}
		host, port = existingHost, existingPort
	} else {
		host = strings.Trim(host, "[]")
	}
	if port == "" {
		port = "22"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("invalid SSH port %q", port)
	}
	return net.JoinHostPort(host, port), nil
}

func sshHostKeyCallback(opts Options) (ssh.HostKeyCallback, error) {
	pin := strings.TrimSpace(opts.SSHHostKeySHA256)
	if pin != "" {
		if !strings.HasPrefix(pin, "SHA256:") {
			pin = "SHA256:" + pin
		}
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			actual := ssh.FingerprintSHA256(key)
			if len(actual) != len(pin) || subtle.ConstantTimeCompare([]byte(actual), []byte(pin)) != 1 {
				return fmt.Errorf("SSH host key mismatch: got %s", actual)
			}
			return nil
		}, nil
	}
	path := strings.TrimSpace(opts.SSHKnownHosts)
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("locate SSH known_hosts: %w", err)
		}
		path = filepath.Join(home, ".ssh", "known_hosts")
	}
	if _, err := utils.ReadFileLimit(path, maxSSHConfigFileSize); err != nil {
		return nil, fmt.Errorf("read SSH known_hosts %s: %w", path, err)
	}
	callback, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("parse SSH known_hosts %s: %w", path, err)
	}
	return callback, nil
}

// Each forwarded channel owns its SSH transport. Its socket addresses describe
// the outbound connection for accounting; x/crypto's channel addresses are zero.
type sshConn struct {
	net.Conn
	reader        deadline.Reader
	readMu        sync.Mutex
	writer        net.Conn
	halfClosed    atomic.Bool
	flushDeadline pipe.Deadline
	writeDone     chan struct{}
	writeErr      error // published by closing writeDone
}

// A full SSH channel window can block without a pending TCP write. The pipe
// admits only the bytes copied into the pump's bounded buffer, so a caller
// can retry the unwritten suffix after refreshing its deadline.
func (c *sshConn) forwardWrites(outgoing, channel net.Conn) {
	_, c.writeErr = io.Copy(channel, outgoing)
	if c.writeErr == nil {
		c.writeErr = utils.CloseWrite(channel)
	}
	close(c.writeDone)
	_ = outgoing.Close()
}

func (c *sshConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.reader.Read(p)
}

func (c *sshConn) SetReadDeadline(t time.Time) error { return c.reader.SetReadDeadline(t) }

func (c *sshConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *sshConn) SetWriteDeadline(t time.Time) error {
	c.flushDeadline.Set(t)
	err := c.writer.SetWriteDeadline(t)
	// After sending EOF to the pump, a CloseWrite may still be waiting
	// for the remote SSH window. Its deadline can still be extended.
	if err == io.ErrClosedPipe && c.halfClosed.Load() {
		return nil
	}
	return err
}

func (c *sshConn) Write(p []byte) (int, error) {
	n, err := c.writer.Write(p)
	if err != nil {
		select {
		case <-c.writeDone:
			if c.writeErr != nil {
				return n, c.writeErr
			}
		default:
		}
	}
	return n, err
}

func (c *sshConn) CloseWrite() error {
	c.halfClosed.Store(true)
	_ = c.writer.Close()
	select {
	case <-c.writeDone:
		return c.writeErr
	default:
	}
	select {
	case <-c.writeDone:
		return c.writeErr
	case <-c.flushDeadline.Wait():
		return os.ErrDeadlineExceeded
	}
}

func (c *sshConn) Close() error {
	err := c.Conn.Close()
	_ = c.writer.Close()
	<-c.writeDone
	c.flushDeadline.Set(time.Time{})
	_ = c.reader.SetReadDeadline(time.Time{})
	return err
}
