package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"goproxy/utils"
)

var Version = "1.0.0"

var (
	rootTrace    bool
	rootPprof    bool
	rootDebugger string
	rootDebugDir string
)

var rootKnownSubcommands = map[string]bool{
	"http":    true,
	"tcp":     true,
	"udp":     true,
	"server":  true,
	"client":  true,
	"bridge":  true,
	"tserver": true,
	"tclient": true,
	"tbridge": true,
	"socks":   true,
	"sps":     true,
	"dns":     true,
	"keygen":  true,
	"tools":   true,
	"rhttp":   true,
	"update":  true,
	"agent":   true,
	"p2p":     true,
	"tun":     true,
}

var rootGlobalBoolFlags = map[string]bool{
	"--debug":   true,
	"--trace":   true,
	"--warn":    true,
	"--nolog":   true,
	"--daemon":  true,
	"--forever": true,
	"--pprof":   true,
}

var rootGlobalValueFlags = map[string]bool{
	"--log":       true,
	"--debugger":  true,
	"--debug-dir": true,
}

var rootCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Open-source proxy toolkit",
	Long: `proxy - open-source proxy toolkit implementation.
Supports HTTP, SOCKS5, TCP, UDP, SPS, DNS, tunnel, and reverse HTTP proxy modes.`,
	Version: Version,
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVar(&rootTrace, "trace", false, "enable trace logging (implies --debug)")
	pf.BoolVar(&rootPprof, "pprof", false, "write CPU, memory, block, goroutine, and threadcreate profiles on exit")
	pf.StringVar(&rootDebugger, "debugger", "", "HTTP pprof debugger listen address or port (e.g. 127.0.0.1:6060 or 6060; bare port binds 127.0.0.1)")
	pf.StringVar(&rootDebugDir, "debug-dir", "", "directory for --pprof output files (default: current directory)")
}

func normalizeRootArgs(args []string) (normalized []string, showVersion bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--version" {
			return nil, true
		}
		if name, _, hasEq := strings.Cut(arg, "="); hasEq {
			if rootGlobalBoolFlags[name] || rootGlobalValueFlags[name] {
				i++
				continue
			}
			break
		}
		if rootGlobalBoolFlags[arg] {
			i++
			continue
		}
		if rootGlobalValueFlags[arg] {
			if i+1 < len(args) {
				i += 2
				continue
			}
			break
		}
		break
	}

	subcmd := ""
	normalized = args
	if i < len(args) && rootKnownSubcommands[args[i]] {
		subcmd = args[i]
		if i > 0 {
			normalized = make([]string, 0, len(args))
			normalized = append(normalized, subcmd)
			normalized = append(normalized, args[:i]...)
			normalized = append(normalized, args[i+1:]...)
		}
	}

	if subcmd != "update" {
		for _, arg := range normalized {
			if arg == "--" {
				break
			}
			if arg == "--version" {
				return nil, true
			}
		}
	}
	return normalized, false
}

func Execute() {
	if os.Getenv(utils.AgentReadyEnv) == "1" || os.Getenv(utils.DaemonReadyEnv) == "1" {
		rootCmd.SetOut(os.Stderr)
	}
	args, err := expandConfigFileArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	args, showVersion := normalizeRootArgs(args)
	if showVersion {
		fmt.Fprintf(rootCmd.OutOrStdout(), "%s version %s\n", rootCmd.Name(), rootCmd.Version)
		return
	}
	rootCmd.SetArgs(args)
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func notifyAgentReady() error {
	if os.Getenv(utils.AgentReadyEnv) == "1" {
		_, err := os.Stdout.Write([]byte{utils.AgentReadyByte})
		return err
	}
	return nil
}

func notifyDaemonReady() error {
	if os.Getenv(utils.DaemonReadyEnv) == "1" {
		utils.DetachDaemonStderr()
		_ = os.Unsetenv(utils.DaemonReadyEnv)
		_, err := os.Stdout.Write([]byte{utils.AgentReadyByte})
		closeErr := os.Stdout.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
	return nil
}

func startDiagnostics(ctx context.Context) (func(), error) {
	var stops []func()
	stopAll := func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	}
	if rootPprof {
		stopProf, err := utils.StartProfiler(rootDebugDir)
		if err != nil {
			return nil, err
		}
		stops = append(stops, stopProf)
	}
	if rootDebugger != "" {
		stopDbg, err := utils.StartDebuggerServer(ctx, rootDebugger)
		if err != nil {
			stopAll()
			return nil, err
		}
		stops = append(stops, stopDbg)
	}
	return stopAll, nil
}

func serviceContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
}

func runService(parent context.Context, svc interface {
	Start(context.Context) error
	Stop()
}) error {
	ctx, stop := serviceContext(parent)
	defer stop()
	stopDiag, err := startDiagnostics(ctx)
	if err != nil {
		return err
	}
	defer stopDiag()
	defer svc.Stop()
	if err := svc.Start(ctx); err != nil {
		return err
	}
	if err := notifyAgentReady(); err != nil {
		return err
	}
	if err := notifyDaemonReady(); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}
