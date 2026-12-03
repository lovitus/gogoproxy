package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"goproxy/ss"
	"goproxy/transport"
	"goproxy/utils"
)

// Peers are configured independently of the CLI.
type tcpCLIWire struct {
	streamKey, tcpsPassword string
	compress                bool
	rawConncrypt            bool
}

func (w tcpCLIWire) payloads(t *testing.T) (request, reply []byte) {
	t.Helper()
	if !w.rawConncrypt {
		return []byte("client bytes across two AES blocks"), []byte("server bytes after HTTP upgrade")
	}
	// OpenSSL vectors for fixture-conncrypt from transport/wire_interop_test.go.
	// A raw socket on the encrypted leg catches even a bypass shared by both peers.
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return unhex("0c709bd2e6acce13dfc03b8bbd57c377be3f3eeb8a7c64e8de8ce055d59639b9f9a7"),
		unhex("1c7980c1edaace13dfc03b8bbd57c671cb18c114963c4217ba4a1f258d8e8f")
}

func (w tcpCLIWire) options() transport.Options {
	return transport.Options{Type: "tcp", EncryptKey: w.streamKey, Compress: w.compress}
}

func (w tcpCLIWire) peer(t *testing.T, c net.Conn, deadline time.Time) net.Conn {
	t.Helper()
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if w.tcpsPassword == "" {
		return c
	}
	spec, err := ss.NewCipherSpec("aes-128-ctr", w.tcpsPassword)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ss.WrapGoProxyStream(c, spec)
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func TestTCPShorthandWireCLI(t *testing.T) {
	const localKey, parentKey = "fixture-local-stream", "fixture-parent-stream"
	const localPassword, parentPassword = "fixture-local-tcps", "fixture-parent-tcps"
	const flagLikeKey = "--parent-tcps-password=fixture-literal"
	plain := tcpCLIWire{}
	pinned := tcpCLIWire{rawConncrypt: true}
	local, parent := tcpCLIWire{streamKey: localKey}, tcpCLIWire{streamKey: parentKey}
	compressedLocal := tcpCLIWire{streamKey: localKey, compress: true}
	compressedParent := tcpCLIWire{streamKey: parentKey, compress: true}
	localTCPS, parentTCPS := tcpCLIWire{tcpsPassword: localPassword}, tcpCLIWire{tcpsPassword: parentPassword}
	for _, tc := range []struct {
		name          string
		args          []string
		local, parent tcpCLIWire
	}{
		{"local-short", []string{"-z", "fixture-conncrypt"}, pinned, plain},
		{"parent-short", []string{"-Z", "fixture-conncrypt"}, plain, pinned},
		{"long-stream-keys", []string{"--local-encrypt", localKey, "--parent-encrypt", parentKey}, local, parent},
		{"long-value-and-order", []string{"-z", localKey, "--local-encrypt", flagLikeKey, "--parent-encrypt=", "-Z", parentKey}, tcpCLIWire{streamKey: flagLikeKey}, parent},
		{"only-inactive-tcps-passwords", []string{"--local-tcps-password", localPassword, "--parent-tcps-password", parentPassword}, plain, plain},
		{"short-and-inactive-long", []string{"-z", localKey, "--local-tcps-password", localPassword, "--parent-tcps-password", parentPassword, "-Z", parentKey}, local, parent},
		{"compressed-local-tcps-parent", []string{"-m", "-z=" + localKey, "-M", "aes-128-ctr", "-Z", parentPassword, "--parent-type=tcps"}, compressedLocal, parentTCPS},
		{"tcps-local-compressed-parent", []string{"-m", "aes-128-ctr", "-z", localPassword, "-M", "-Z", parentKey, "-ttcps"}, localTCPS, compressedParent},
		{"tcps-long", []string{"--parent-tcps-password", parentPassword, "--local-tcps-password", localPassword, "--parent-tcps-method=", "--parent-tcps-method=aes-128-ctr", "--local-tcps-method=aes-128-ctr", "-t", "tcps", "-T", "tcps"}, localTCPS, parentTCPS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory, err := transport.NewListener(tc.parent.options())
			if err != nil {
				t.Fatal(err)
			}
			origin, err := factory.Listen(t.Context(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			entry := aliasCLIAddr(t)
			startAliasCLI(t, append([]string{"tcp", "-p", entry, "-P", origin.Addr().String()}, tc.args...)...)

			deadline := time.Now().Add(5 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			stop := context.AfterFunc(ctx, func() { _ = origin.Close() })
			defer stop()
			dialer, err := transport.NewDialer(tc.local.options())
			if err != nil {
				t.Fatal(err)
			}
			c, err := dialer.Dial(ctx, entry)
			if err != nil {
				t.Fatal(err)
			}
			client := tc.local.peer(t, c, deadline)
			request, wantReply := tc.local.payloads(t)
			wantRequest, reply := tc.parent.payloads(t)
			if err := utils.WriteFull(client, request); err != nil {
				t.Fatal(err)
			}
			c, err = origin.Accept()
			if err != nil {
				t.Fatal(err)
			}
			server := tc.parent.peer(t, c, deadline)
			got := make([]byte, len(wantRequest))
			if _, err := io.ReadFull(server, got); err != nil {
				t.Fatalf("read request at origin: %v", err)
			}
			if !bytes.Equal(got, wantRequest) {
				t.Fatal("origin request bytes differ from the expected wire payload")
			}
			if err := utils.WriteFull(server, reply); err != nil {
				t.Fatal(err)
			}
			got = make([]byte, len(wantReply))
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatalf("read origin reply at client: %v", err)
			}
			if !bytes.Equal(got, wantReply) {
				t.Fatal("client reply bytes differ from the expected wire payload")
			}
		})
	}
}

func TestTCPShorthandRejectionCLI(t *testing.T) {
	const marker = "fixture-sensitive-argument"
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	for _, tc := range []struct {
		name, hint string
		args       []string
	}{
		{"method-on-plain", "--local-compress", []string{"-m", "aes-128-ctr", "-z", marker}},
		{"tcps-missing-method", "--local-", []string{"-t", "tcps", "-m", "-z=" + marker}},
		{"tcps-parent-group-as-method", "--parent-tcps-method", []string{"-MZ" + marker, "-T", "tcps"}},
		{"tcps-parent-group-before-override", "--parent-tcps-method", []string{"-MZ" + marker, "--parent-tcps-method=aes-128-ctr", "-T", "tcps"}},
		{"blank-parent-method", "--parent-tcps-method", []string{"-T", "tcps", "--parent-tcps-method= \t", "-Z", marker}},
		{"parent-missing-password", "--parent-", []string{"-Z", "--local-encrypt=" + marker}},
		{"empty-short", "--local-encrypt", []string{"-z="}},
		{"udp-stream-key", "--parent-encrypt", []string{"-Z", marker, "-T", "udp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			args := append([]string{"tcp", "-p", occupied.Addr().String(), "-P", occupied.Addr().String()}, tc.args...)
			child, err := utils.ServiceCommand(ctx, args)
			if err != nil {
				t.Fatal(err)
			}
			child.Dir = t.TempDir()
			child.Env = append(child.Env, aliasCLIChild+"=1", utils.AgentReadyEnv+"=1")
			var diagnostic bytes.Buffer
			child.Stderr = &diagnostic
			ready, err := child.Output()
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || len(ready) != 0 {
				t.Fatal("expected a startup rejection before readiness")
			}
			if bytes.Contains(diagnostic.Bytes(), []byte(marker)) {
				t.Fatal("startup diagnostics disclosed the credential")
			}
			msg := strings.TrimSpace(diagnostic.String())
			if !strings.Contains(msg[strings.LastIndexByte(msg, '\n')+1:], tc.hint) {
				t.Fatalf("startup error did not identify the setting %s", tc.hint)
			}
		})
	}
}
