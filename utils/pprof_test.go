package utils

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestStartProfilerWritesAllProfiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "profiles")
	stop, err := StartProfiler(dir)
	if err != nil {
		t.Fatalf("StartProfiler: %v", err)
	}

	// Trigger a brief blocking operation so block profiling exercises cleanly.
	ch := make(chan struct{})
	go func() {
		time.Sleep(5 * time.Millisecond)
		close(ch)
	}()
	<-ch

	stop()
	stop() // verify idempotency

	for _, name := range []string{"cpu.prof", "memory.prof", "block.prof", "goroutine.prof", "threadcreate.prof"} {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("missing profile %s: %v", name, err)
		}
		if info.Size() == 0 {
			t.Fatalf("profile %s is empty", name)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatalf("profile %s mode = %o, want owner-only permissions", name, info.Mode().Perm())
		}
	}
	if runtime.GOOS != "windows" {
		if dirInfo, err := os.Stat(dir); err != nil {
			t.Fatalf("stat debug dir: %v", err)
		} else if dirInfo.Mode().Perm()&0077 != 0 {
			t.Fatalf("debug dir mode = %o, want owner-only permissions", dirInfo.Mode().Perm())
		}

		// Pre-existing broadly readable profile files must be tightened to 0600 before writing.
		preDir := t.TempDir()
		for _, name := range []string{"cpu.prof", "memory.prof"} {
			p := filepath.Join(preDir, name)
			if err := os.WriteFile(p, []byte("stale"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0644); err != nil {
				t.Fatal(err)
			}
		}
		stop2, err := StartProfiler(preDir)
		if err != nil {
			t.Fatalf("StartProfiler pre-existing: %v", err)
		}
		stop2()
		for _, name := range []string{"cpu.prof", "memory.prof"} {
			info, err := os.Stat(filepath.Join(preDir, name))
			if err != nil {
				t.Fatalf("stat %s: %v", name, err)
			}
			if info.Mode().Perm()&0077 != 0 {
				t.Fatalf("pre-existing %s mode = %o, want owner-only 0600", name, info.Mode().Perm())
			}
		}

		// Symlinks at profile destinations must be rejected.
		symDir := t.TempDir()
		target := filepath.Join(symDir, "target.txt")
		if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(symDir, "cpu.prof")); err != nil {
			t.Fatal(err)
		}
		if stop3, err := StartProfiler(symDir); err == nil {
			stop3()
			t.Fatal("expected StartProfiler to reject symlink cpu.prof")
		}
	}
}

func TestStartDebuggerServerEndpointsAndShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, stop, err := startDebuggerServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startDebuggerServer: %v", err)
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}

	for _, path := range []string{"/proxy/.pprof/", "/debug/pprof/", "/proxy/.pprof/heap", "/debug/pprof/goroutine"} {
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			stop()
			t.Fatalf("GET %s: %v", path, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			stop()
			t.Fatalf("read %s: %v", path, readErr)
		}
		if resp.StatusCode != http.StatusOK {
			stop()
			t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
		if len(body) == 0 {
			stop()
			t.Fatalf("GET %s returned empty body", path)
		}
	}

	stop()
	stop() // verify idempotency

	if resp, err := client.Get("http://" + addr + "/proxy/.pprof/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("debugger server still accepted requests after stop()")
	}
}

func TestStartDebuggerServerNormalizeAndErrors(t *testing.T) {
	cases := map[string]string{
		"6060":           "127.0.0.1:6060",
		" 6060 ":         "127.0.0.1:6060",
		":6060":          ":6060",
		"127.0.0.1:6060": "127.0.0.1:6060",
		"":               "",
	}
	for in, want := range cases {
		if got := normalizeDebuggerAddr(in); got != want {
			t.Fatalf("normalizeDebuggerAddr(%q) = %q, want %q", in, got, want)
		}
	}

	if _, err := StartDebuggerServer(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty debugger address")
	}

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	if stop, err := StartDebuggerServer(context.Background(), occupied.Addr().String()); err == nil {
		stop()
		t.Fatal("expected synchronous bind error for occupied address")
	}

	ctx, cancel := context.WithCancel(context.Background())
	addr, stop, err := startDebuggerServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startDebuggerServer: %v", err)
	}
	defer stop()
	cancel()
	client := &http.Client{
		Timeout:   time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := client.Get("http://" + addr + "/debug/pprof/")
		if err != nil {
			break
		}
		_ = resp.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("debugger server still accepted requests after context cancel")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
