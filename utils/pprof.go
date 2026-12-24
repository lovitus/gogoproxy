package utils

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	hpprof "net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	rpprof "runtime/pprof"
	"strings"
	"sync"
	"time"
)

// StartProfiler starts CPU and block profiling and returns an idempotent stop
// function that flushes cpu.prof, memory.prof, block.prof, goroutine.prof, and
// threadcreate.prof into debugDir.
func StartProfiler(debugDir string) (stop func(), err error) {
	debugDir = strings.TrimSpace(debugDir)
	if debugDir == "" {
		debugDir = "."
	}
	if err := os.MkdirAll(debugDir, 0700); err != nil {
		return nil, fmt.Errorf("create debug dir %s: %w", debugDir, err)
	}
	cpuPath := filepath.Join(debugDir, "cpu.prof")
	cpuFile, err := openPrivateFile(cpuPath)
	if err != nil {
		return nil, fmt.Errorf("create cpu profile %s: %w", cpuPath, err)
	}
	if err := rpprof.StartCPUProfile(cpuFile); err != nil {
		_ = cpuFile.Close()
		_ = os.Remove(cpuPath)
		return nil, fmt.Errorf("start cpu profile: %w", err)
	}
	runtime.SetBlockProfileRate(1)
	var once sync.Once
	stop = func() {
		once.Do(func() {
			rpprof.StopCPUProfile()
			if err := cpuFile.Close(); err != nil {
				Warn("pprof close cpu.prof: %v", err)
			}
			runtime.GC()
			profiles := []struct {
				file string
				name string
			}{
				{file: "memory.prof", name: "heap"},
				{file: "block.prof", name: "block"},
				{file: "goroutine.prof", name: "goroutine"},
				{file: "threadcreate.prof", name: "threadcreate"},
			}
			for _, p := range profiles {
				if err := writeProfile(filepath.Join(debugDir, p.file), p.name); err != nil {
					Warn("pprof write %s: %v", p.file, err)
				}
			}
			runtime.SetBlockProfileRate(0)
		})
	}
	return stop, nil
}

func openPrivateFile(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("profile path %s is not a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func writeProfile(path, name string) error {
	prof := rpprof.Lookup(name)
	if prof == nil {
		return fmt.Errorf("pprof profile %q not found", name)
	}
	f, err := openPrivateFile(path)
	if err != nil {
		return err
	}
	writeErr := prof.WriteTo(f, 0)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func normalizeDebuggerAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	for i := 0; i < len(addr); i++ {
		if addr[i] < '0' || addr[i] > '9' {
			return addr
		}
	}
	return "127.0.0.1:" + addr
}

func newDebuggerMux() *http.ServeMux {
	mux := http.NewServeMux()
	for _, prefix := range []string{"/proxy/.pprof/", "/debug/pprof/"} {
		mux.HandleFunc(prefix, hpprof.Index)
		mux.HandleFunc(prefix+"cmdline", hpprof.Cmdline)
		mux.HandleFunc(prefix+"profile", hpprof.Profile)
		mux.HandleFunc(prefix+"symbol", hpprof.Symbol)
		mux.HandleFunc(prefix+"trace", hpprof.Trace)
		for _, name := range []string{"goroutine", "heap", "threadcreate", "block", "allocs", "mutex"} {
			mux.Handle(prefix+name, hpprof.Handler(name))
		}
	}
	return mux
}

// StartDebuggerServer starts a dedicated HTTP pprof server exposing both
// /proxy/.pprof/ (v15.2 path) and /debug/pprof/. Bind failures are returned
// synchronously.
func StartDebuggerServer(ctx context.Context, addr string) (stop func(), err error) {
	_, stop, err = startDebuggerServer(ctx, addr)
	return stop, err
}

func startDebuggerServer(ctx context.Context, addr string) (string, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	addr = normalizeDebuggerAddr(addr)
	if addr == "" {
		return "", nil, errors.New("debugger address is empty")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, fmt.Errorf("listen debugger %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           newDebuggerMux(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			Warn("debugger server %s: %v", ln.Addr(), err)
		}
	}()
	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
			<-done
		})
	}
	stopCtx := context.AfterFunc(ctx, shutdown)
	stop := func() {
		stopCtx()
		shutdown()
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && (tcpAddr.IP == nil || tcpAddr.IP.IsUnspecified() || !tcpAddr.IP.IsLoopback()) {
		Warn("debugger server listening on non-loopback address %s without authentication", ln.Addr())
	} else {
		Info("debugger server listening on %s", ln.Addr())
	}
	return ln.Addr().String(), stop, nil
}
