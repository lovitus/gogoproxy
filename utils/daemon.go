package utils

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Agent and daemon children reserve stdout for a single startup acknowledgment.
// Service output stays on stderr or the configured log file.
const AgentReadyEnv = "_PROXY_AGENT_READY"
const DaemonReadyEnv = "_PROXY_DAEMON_READY"
const AgentReadyByte byte = 1

const (
	daemonStartTimeout   = 15 * time.Second
	maxDaemonStderrBytes = 64 << 10
)

type boundedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rem := b.limit - b.buf.Len(); rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func setEnvVars(env []string, pairs ...string) []string {
	override := make(map[string]string, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		override[pairs[i]] = pairs[i+1]
	}
	out := make([]string, 0, len(env)+len(override))
	seen := make(map[string]bool, len(override))
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if v, replace := override[k]; replace {
				if !seen[k] {
					out = append(out, k+"="+v)
					seen[k] = true
				}
				continue
			}
		}
		out = append(out, kv)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		k := pairs[i]
		if !seen[k] {
			out = append(out, k+"="+pairs[i+1])
			seen[k] = true
		}
	}
	return out
}

// Daemonize forks the current process to run in the background and waits for
// pre-flight startup/bind confirmation before exiting.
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
	cmd.Env = setEnvVars(os.Environ(), "_PROXY_DAEMON", "1", DaemonReadyEnv, "1")
	cmd.Stdin = nil
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon stdout pipe error: %v\n", err)
		os.Exit(1)
	}
	stderrBuf := &boundedBuffer{limit: maxDaemonStderrBytes}
	cmd.Stderr = stderrBuf
	cmd.SysProcAttr = daemonSysProcAttr()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "daemon start error: %v\n", err)
		os.Exit(1)
	}

	type readResult struct {
		b   byte
		err error
	}
	readCh := make(chan readResult, 1)
	go func() {
		var ready [1]byte
		_, err := io.ReadFull(stdout, ready[:])
		readCh <- readResult{b: ready[0], err: err}
	}()

	select {
	case res := <-readCh:
		if res.err == nil && res.b == AgentReadyByte {
			_ = stdout.Close()
			fmt.Fprintf(os.Stdout, "daemon started, pid: %d\n", cmd.Process.Pid)
			os.Exit(0)
		}
		_ = stdout.Close()
		if res.err == nil {
			_ = signalServiceStop(cmd.Process)
		}
		waitErr := cmd.Wait()
		if data := stderrBuf.Bytes(); len(data) > 0 {
			_, _ = os.Stderr.Write(data)
		}
		if res.err == nil {
			fmt.Fprintf(os.Stderr, "daemon start failed: unexpected stdout byte 0x%02x\n", res.b)
		}
		exitCode := 1
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) && exitErr.ExitCode() > 0 {
			exitCode = exitErr.ExitCode()
		}
		os.Exit(exitCode)
	case <-time.After(daemonStartTimeout):
		_ = signalServiceStop(cmd.Process)
		killTimer := time.AfterFunc(2*time.Second, func() {
			_ = cmd.Process.Kill()
			_ = stdout.Close()
		})
		<-readCh
		_ = cmd.Wait()
		killTimer.Stop()
		if data := stderrBuf.Bytes(); len(data) > 0 {
			_, _ = os.Stderr.Write(data)
		}
		fmt.Fprintf(os.Stderr, "daemon start timeout after %s\n", daemonStartTimeout)
		os.Exit(1)
	}
}

// ServiceCommand runs one foreground service. Its parent owns its shutdown
// even when a saved service configuration contains --daemon or --forever.
func ServiceCommand(ctx context.Context, args []string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = setEnvVars(os.Environ(), "_PROXY_CHILD", "1", "_PROXY_DAEMON", "1", DaemonReadyEnv, "0")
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
	daemonReady := os.Getenv(DaemonReadyEnv) == "1"
	first := true
	for ctx.Err() == nil {
		cmd, err := ServiceCommand(ctx, os.Args[1:])
		if err != nil {
			return err
		}
		if first && daemonReady {
			first = false
			cmd.Env = setEnvVars(cmd.Env, DaemonReadyEnv, "1")
			cmd.Stdin = nil
			cmd.Stderr = os.Stderr
			childStdout, err := cmd.StdoutPipe()
			if err != nil {
				return err
			}
			if err := cmd.Start(); err != nil {
				return err
			}
			var ready [1]byte
			_, readErr := io.ReadFull(childStdout, ready[:])
			_ = childStdout.Close()
			if readErr != nil || ready[0] != AgentReadyByte {
				if readErr == nil {
					_ = signalServiceStop(cmd.Process)
				}
				waitErr := cmd.Wait()
				if ctx.Err() != nil {
					return nil
				}
				if waitErr != nil {
					return fmt.Errorf("service exited before startup: %w", waitErr)
				}
				return errors.New("service exited before confirming startup")
			}
			DetachDaemonStderr()
			_, writeErr := os.Stdout.Write([]byte{AgentReadyByte})
			_ = os.Stdout.Close()
			_ = os.Unsetenv(DaemonReadyEnv)
			if logFile == "" || quiet {
				stdout, stderr = nil, nil
			}
			if writeErr != nil {
				_ = signalServiceStop(cmd.Process)
				_ = cmd.Wait()
				return writeErr
			}
			if err := cmd.Wait(); err == nil || ctx.Err() != nil {
				return nil
			} else if stderr != nil {
				fmt.Fprintf(stderr, "[forever] child exited: %v, restarting in 5s\n", err)
			}
		} else {
			first = false
			stdin := os.Stdin
			if daemonReady {
				stdin = nil
			}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
			if err := cmd.Run(); err == nil || ctx.Err() != nil {
				return nil
			} else if stderr != nil {
				fmt.Fprintf(stderr, "[forever] child exited: %v, restarting in 5s\n", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}
