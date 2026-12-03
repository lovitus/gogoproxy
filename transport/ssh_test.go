package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"goproxy/utils"

	"golang.org/x/crypto/ssh"
)

func TestSSHForwardRecoversFromReadAndWriteDeadlines(t *testing.T) {
	for _, mode := range []string{"resume-write", "resume-half-close", "close-blocked-channel"} {
		t.Run(mode, func(t *testing.T) { sshForwardDeadline(t, mode) })
	}
}

func sshForwardDeadline(t *testing.T, mode string) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(end)
	received, resume := make(chan struct{}), make(chan struct{})
	peer := make(chan error, 1)
	go func() {
		peer <- func() error {
			raw, err := listener.Accept()
			if err != nil {
				return err
			}
			defer raw.Close()
			_ = raw.SetDeadline(end)
			cfg := &ssh.ServerConfig{NoClientAuth: true}
			cfg.AddHostKey(signer)
			session, channels, requests, err := ssh.NewServerConn(raw, cfg)
			if err != nil {
				return err
			}
			defer session.Close()
			go ssh.DiscardRequests(requests)
			incoming, ok := <-channels
			if !ok || incoming.ChannelType() != "direct-tcpip" {
				return errors.New("missing TCP forwarding channel")
			}
			ch, requests, err := incoming.Accept()
			if err != nil {
				return err
			}
			defer ch.Close()
			go ssh.DiscardRequests(requests)
			digest := sha256.New()
			if _, err = io.CopyN(digest, ch, 1); err != nil {
				return err
			}
			close(received)
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
			if _, err = io.Copy(digest, ch); err != nil {
				return err
			}
			_, err = ch.Write(digest.Sum(nil))
			return err
		}()
	}()

	d, err := NewDialer(Options{Type: "ssh", SSHHost: listener.Addr().String(), SSHUser: "fixture",
		SSHHostKeySHA256: ssh.FingerprintSHA256(signer.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.Dial(ctx, "origin.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var reply [sha256.Size]byte
	if _, err := conn.Read(reply[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("silent channel read = %v, want deadline", err)
	}
	if err := conn.SetReadDeadline(end); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 6<<20) // Exceeds the SSH receive window.
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	sent := make(chan result, 1)
	go func() {
		n, err := conn.Write(payload)
		sent <- result{n, err}
	}()
	select {
	case <-received:
	case err := <-peer:
		t.Fatalf("SSH peer stopped before receiving data: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var partial result
	select {
	case partial = <-sent:
	case <-ctx.Done():
		t.Fatal("write blocked past its deadline")
	}
	if !errors.Is(partial.err, os.ErrDeadlineExceeded) || partial.n <= 0 || partial.n >= len(payload) {
		t.Fatalf("flow-controlled write = %d, %v", partial.n, partial.err)
	}
	if mode == "resume-half-close" {
		if err := utils.CloseWrite(conn); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("half-close with full SSH window: %v", err)
		}
	}
	if err := conn.SetWriteDeadline(end); err != nil {
		t.Fatalf("refresh pending SSH write deadline: %v", err)
	}
	if mode == "close-blocked-channel" {
		go func() {
			n, err := conn.Write(payload[partial.n:])
			sent <- result{n, err}
		}()
		closed := make(chan error, 1)
		go func() { closed <- conn.Close() }()
		select {
		case err := <-closed:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("closing a full channel blocked")
		}
		close(resume)
		select {
		case out := <-sent:
			if out.err == nil || out.n == len(payload)-partial.n {
				t.Fatalf("interrupted write = %d, %v", out.n, out.err)
			}
		case <-ctx.Done():
			t.Fatal("full close left a blocked writer")
		}
		select {
		case <-peer:
		case <-ctx.Done():
			t.Fatal("full close left the SSH peer running")
		}
		return
	}
	close(resume)
	if mode == "resume-write" {
		if err := utils.WriteFull(conn, payload[partial.n:]); err != nil {
			t.Fatal(err)
		}
	} else {
		payload = payload[:partial.n]
	}
	if err := utils.CloseWrite(conn); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	if !bytes.Equal(reply[:], want[:]) {
		t.Fatal("peer received a different byte stream after the deadline")
	}
	if err := <-peer; err != nil {
		t.Fatal(fmt.Errorf("SSH peer: %w", err))
	}
}
