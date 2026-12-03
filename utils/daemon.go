package utils

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// Agent children reserve stdout for a single startup acknowledgment. Service
// output stays on stderr or the configured log file.
const AgentReadyEnv = "_PROXY_AGENT_READY"
const AgentReadyByte byte = 1

// Daemonize forks the current process to run in the background.
// The parent exits; the child continues.
func Daemonize() {
	if os.Getenv("_PROXY_DAEMON") == "1" {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = append(os.Environ(), "_PROXY_DAEMON=1")
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = daemonSysProcAttr()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "daemon start error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("daemon started, pid: %d\n", cmd.Process.Pid)
	os.Exit(0)
}

// ServiceCommand runs one foreground service. Its parent owns its shutdown
// even when a saved service configuration contains --daemon or --forever.
func ServiceCommand(ctx context.Context, args []string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = append(os.Environ(), "_PROXY_CHILD=1", "_PROXY_DAEMON=1")
	cmd.Cancel = func() error { return signalServiceStop(cmd.Process) }
	cmd.WaitDelay = 10 * time.Second
	return cmd, nil
}

// Forever waits five seconds before restarting a service that exited abnormally.
func Forever(logFile string) {
	if os.Getenv("_PROXY_CHILD") == "1" {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	err := supervise(ctx, logFile)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func supervise(ctx context.Context, logFile string) error {
	logging.RLock()
	quiet := logging.nolog
	logging.RUnlock()
	var stdout, stderr io.Writer = os.Stdout, os.Stderr
	if quiet {
		// A nil Cmd output goes to the null device without a copy goroutine.
		stdout, stderr = nil, nil
	} else if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("open supervisor log: %w", err)
		}
		defer f.Close()
		stdout, stderr = f, f
	}
	for ctx.Err() == nil {
		cmd, err := ServiceCommand(ctx, os.Args[1:])
		if err != nil {
			return err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
		if err := cmd.Run(); err == nil || ctx.Err() != nil {
			return nil
		} else if stderr != nil {
			fmt.Fprintf(stderr, "[forever] child exited: %v, restarting in 5s\n", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}
