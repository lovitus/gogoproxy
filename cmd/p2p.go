package cmd

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"goproxy/p2p"
	"goproxy/utils"

	"github.com/spf13/cobra"
	"github.com/xtaci/smux"
)

func init() {
	rootCmd.AddCommand(p2pCmd)
	f := p2pCmd.Flags()
	f.StringP("stun", "", "", "STUN server address (default: stun.l.google.com:19302)")
	f.IntP("port", "p", 0, "local UDP port for hole-punching (0=random)")
	f.StringP("peer", "", "", "peer reflexive address host:port (obtained from --discover on peer side)")
	f.DurationP("timeout", "", 15*time.Second, "hole-punch timeout")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key for encrypted P2P transport")
	addKCPTuningFlags(f)
	f.StringSliceP("local", "l", []string{":12345"}, "local TCP listen address(es) to forward over P2P tunnel")
	f.StringP("target", "T", "", "target address to forward to on the peer side")
	f.BoolP("discover", "d", false, "only discover and print public address, then exit")
	f.BoolP("daemon", "D", false, "run as daemon")
	f.BoolP("forever", "f", false, "auto-restart on crash")
	f.StringP("log-file", "L", "", "log file path")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug logging")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var p2pCmd = &cobra.Command{
	Use:   "p2p",
	Short: "P2P NAT traversal via UDP hole-punching (STUN)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		setupLogging(f)
		if mustBool(f, "daemon") {
			utils.Daemonize()
		}
		if mustBool(f, "forever") {
			utils.Forever(logPath(f))
		}

		stunSrv := mustStr(f, "stun")
		port := mustInt(f, "port")
		peerAddr := mustStr(f, "peer")
		timeout := mustDuration(f, "timeout")
		kcpKey := mustStr(f, "kcp-key")
		discoverOnly := mustBool(f, "discover")

		if !discoverOnly && peerAddr == "" {
			return fmt.Errorf("--peer is required for hole-punching (get it from --discover on the peer)")
		}
		var locals []string
		if !discoverOnly {
			var err error
			locals, err = mustExpandedAddrs(f, "local")
			if err != nil {
				return err
			}
		}
		kcpCfg := mustKCPConfig(f)
		ctx, stop := serviceContext(cmd.Context())
		defer stop()
		if !discoverOnly {
			stopDiag, err := startDiagnostics(ctx)
			if err != nil {
				return err
			}
			defer stopDiag()
		}
		puncher, err := p2p.Prepare(port)
		if err != nil {
			return err
		}
		defer puncher.Close()
		stopPunch := context.AfterFunc(ctx, func() { _ = puncher.Close() })
		defer stopPunch()
		mapped, err := puncher.DiscoverAddr(stunSrv, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("stun discover: %w", err)
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Public address: %s\n", mapped)
		if discoverOnly {
			return nil
		}

		fmt.Fprintf(out, "Hole-punching to peer %s ...\n", peerAddr)
		conv := p2p.ConversationID(mapped.String(), peerAddr, kcpKey)
		var directConn net.Conn
		if kcpCfg != nil {
			directConn, err = puncher.PunchKCPConfig(peerAddr, *kcpCfg, conv, timeout)
		} else {
			directConn, err = puncher.PunchKCP(peerAddr, kcpKey, conv, timeout)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("hole-punch failed: %w", err)
		}
		stopPunch()
		fmt.Fprintf(out, "Hole-punch succeeded! Peer: %s\n", directConn.RemoteAddr())
		sess, err := newP2PSmuxSession(directConn, mapped.String(), peerAddr)
		if err != nil {
			_ = directConn.Close()
			return fmt.Errorf("smux session: %w", err)
		}
		return forwardP2P(ctx, sess, locals, mustStr(f, "target"), out)
	},
}

func forwardP2P(parent context.Context, sess *smux.Session, locals []string, target string, out io.Writer) error {
	ctx, cancel := context.WithCancelCause(parent)
	var listeners []net.Listener
	var workers sync.WaitGroup
	defer func() {
		cancel(nil)
		for _, ln := range listeners {
			_ = ln.Close()
		}
		_ = sess.Close()
		workers.Wait()
	}()

	var lc net.ListenConfig
	for _, addr := range locals {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("p2p listen %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
	}
	if err := notifyAgentReady(); err != nil {
		return err
	}
	if err := notifyDaemonReady(); err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	workers.Go(func() {
		for {
			stream, err := sess.AcceptStream()
			if err != nil {
				cancel(fmt.Errorf("p2p accept stream: %w", err))
				return
			}
			if target == "" {
				_ = stream.Close()
				continue
			}
			workers.Go(func() {
				dst, err := dialer.DialContext(ctx, "tcp", target)
				if err != nil {
					_ = stream.Close()
					if ctx.Err() == nil {
						utils.Warn("p2p: dial %s: %v", target, err)
					}
					return
				}
				utils.RelayContext(ctx, stream, dst, 0, nil, nil, nil)
			})
		}
	})
	for _, ln := range listeners {
		fmt.Fprintf(out, "p2p listening on %s\n", ln.Addr())
		workers.Go(func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					cancel(fmt.Errorf("p2p accept on %s: %w", ln.Addr(), err))
					return
				}
				workers.Go(func() {
					stream, err := sess.OpenStream()
					if err != nil {
						_ = conn.Close()
						if ctx.Err() == nil {
							utils.Warn("p2p: open stream: %v", err)
						}
						return
					}
					utils.RelayContext(ctx, conn, stream, 0, nil, nil, nil)
				})
			}
		})
	}
	<-ctx.Done()
	if parent.Err() != nil {
		return nil
	}
	return context.Cause(ctx)
}

func newP2PSmuxSession(conn net.Conn, localAddr, peerAddr string) (*smux.Session, error) {
	role := p2pSessionRole(localAddr, peerAddr)
	if role == "client" {
		return smux.Client(conn, smux.DefaultConfig())
	}
	return smux.Server(conn, smux.DefaultConfig())
}

func p2pSessionRole(localAddr, peerAddr string) string {
	if strings.Compare(localAddr, peerAddr) < 0 {
		return "client"
	}
	return "server"
}
