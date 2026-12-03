package sps

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"goproxy/ss"
)

func TestSPSAcceptsShadowsocksTCP(t *testing.T) {
	testSPSAcceptsShadowsocksTCP(t, "aes-256-cfb")
}

func TestSPSShadowsocksUDP(t *testing.T) {
	if os.Getenv("SPS_SSUDP_SERVER") == "1" {
		runSPSShadowsocksUDPServer(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "TestSPSShadowsocksUDP")
	cmd.Env = append(os.Environ(), "SPS_SSUDP_SERVER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		t.Fatal("child did not print service address")
	}
	serviceAddr := scanner.Text()
	target := startTestUDPEcho(t)
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := ss.NewCipherSpec("aes-256-gcm", "secret")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := ss.WrapPacketConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ss.PacketWithAddr(target, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", serviceAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo(plain, udpAddr); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	respTarget, payload, err := ss.SplitPacket(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if respTarget != target || string(payload) != "ping" {
		t.Fatalf("target=%q payload=%q", respTarget, payload)
	}
}

func runSPSShadowsocksUDPServer(t *testing.T) {
	portLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := portLn.Addr().String()
	_ = portLn.Close()
	target := startTestUDPEcho(t)
	_ = target
	svc, err := New(Config{
		LocalAddrs:   []string{addr},
		LocalType:    "tcp",
		SSMethod:     "aes-256-gcm",
		SSKey:        "secret",
		SSUDPEnabled: true,
		Timeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	fmt.Fprintln(os.Stdout, addr)
	time.Sleep(10 * time.Second)
}

func testSPSAcceptsShadowsocksTCP(t *testing.T, method string) {
	target := startTestEcho(t)
	svc, err := New(Config{
		LocalAddrs: []string{"127.0.0.1:0"},
		LocalType:  "tcp",
		SSMethod:   method,
		SSKey:      "secret",
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if len(svc.lners) != 1 {
		t.Fatalf("listeners = %d", len(svc.lners))
	}

	raw, err := net.DialTimeout("tcp", svc.lners[0].Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := ss.NewCipherSpec(method, "secret")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ss.WrapClientConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.WriteAddr(conn, target); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", string(buf))
	}
}

func startTestEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	var workers sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		workers.Wait()
	})
	workers.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			})
		}
	})
	return ln.Addr().String()
}

func startTestUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr) //nolint:errcheck
		}
	}()
	return pc.LocalAddr().String()
}
