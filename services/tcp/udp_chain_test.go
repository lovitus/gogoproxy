package tcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	svcudp "goproxy/services/udp"
	"goproxy/utils"
)

func TestTCPUDPPortBudgetDeliversLargeAndSmallSources(t *testing.T) {
	const rate = 512
	origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentType: "udp", PortRate: rate,
		ParentAddrs: []string{origin.LocalAddr().String()}, LBRetryTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	stream, err := net.DialTimeout("tcp4", svc.lners[0].Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline := time.Now().Add(7 * time.Second)
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := origin.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	const smallSource, largeSource = "127.0.0.1:31001", "127.0.0.1:31002"
	var buf [4 * rate]byte
	if err := utils.WriteAddressedUDPFrame(stream, smallSource, []byte("prime"), svcudp.SourceAddressLimit); err != nil {
		t.Fatal(err)
	}
	n, smallPeer, err := origin.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "prime" {
		t.Fatalf("initial framed datagram at UDP origin: %q, %v", buf[:n], err)
	}
	large := bytes.Repeat([]byte("L"), 3*rate)
	start := time.Now()
	if err := utils.WriteAddressedUDPFrame(stream, largeSource, large, svcudp.SourceAddressLimit); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	writerDone := make(chan error, 1)
	// A few bytes per second leave ample bandwidth for the other datagram.
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				writerDone <- nil
				return
			case <-ticker.C:
				if err := utils.WriteAddressedUDPFrame(stream, smallSource, []byte("s"), svcudp.SourceAddressLimit); err != nil {
					writerDone <- err
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		if err := <-writerDone; err != nil {
			t.Errorf("writing small datagram: %v", err)
		}
	}()
	var largePeer net.Addr
	smallSeen := false
	for largePeer == nil || !smallSeen {
		n, from, err := origin.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("waiting for the two framed sources at the UDP origin: %v", err)
		}
		switch {
		case bytes.Equal(buf[:n], large) && from.String() != smallPeer.String():
			if elapsed := time.Since(start); elapsed < 1600*time.Millisecond {
				t.Fatalf("%d-byte datagram passed the shared %d B/s port after %s", n, rate, elapsed)
			}
			largePeer = from
		case string(buf[:n]) == "s" && from.String() == smallPeer.String():
			smallSeen = true
		default:
			t.Fatal("origin received incorrect bytes or source mapping")
		}
	}
	if _, err := origin.WriteTo([]byte("reply"), largePeer); err != nil {
		t.Fatal(err)
	}
	source, reply, err := utils.ReadAddressedUDPFrame(stream, svcudp.SourceAddressLimit)
	if err != nil || source != largeSource || string(reply) != "reply" {
		t.Fatalf("TCP client received source %q, body %q, error %v", source, reply, err)
	}
}

func TestTCPUDPReturnsRepliesToV152FrameSources(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, ParentType: "udp",
		ParentAddrs: []string{target.LocalAddr().String()}, LBRetryTime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	stream, err := net.Dial("tcp", svc.lners[0].Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = target.SetDeadline(deadline)
	_ = stream.SetDeadline(deadline)
	// A single TCP write carries two sources. Build and read the fixture
	// directly from its little-endian fields, independently of the proxy.
	sources := []string{"127.0.0.1:31001", "[::1]:31002"}
	requests := []string{"one", "two"}
	var frames []byte
	for i, source := range sources {
		frames = binary.LittleEndian.AppendUint16(frames, uint16(len(source)))
		frames = append(frames, source...)
		frames = binary.LittleEndian.AppendUint16(frames, uint16(len(requests[i])))
		frames = append(frames, requests[i]...)
	}
	if _, err := stream.Write(frames); err != nil {
		t.Fatal(err)
	}
	// FIN ends the request stream. The peer may send zero or many replies
	// for each datagram after all requests have reached the UDP target.
	if err := stream.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var buf [64]byte
	peers := map[string]net.Addr{}
	for range sources {
		n, from, err := target.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		peers[string(buf[:n])] = from
	}
	if peers["one"] == nil || peers["two"] == nil || peers["one"].String() == peers["two"].String() {
		t.Fatalf("UDP source mapping %v", peers)
	}
	readField := func() string {
		var n uint16
		if err := binary.Read(stream, binary.LittleEndian, &n); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(stream, b); err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, i := range []int{1, 0} {
		reply := []string{"", "second response"}[i]
		if _, err := target.WriteTo([]byte(reply), peers[requests[i]]); err != nil {
			t.Fatal(err)
		}
		from, got := readField(), readField()
		if from != sources[i] || got != reply {
			t.Fatalf("reply source=%q body=%q, want %q %q", from, got, sources[i], reply)
		}
	}
	if _, err := target.WriteTo([]byte("one more"), peers["one"]); err != nil {
		t.Fatal(err)
	}
	if source, body := readField(), readField(); source != sources[0] || body != "one more" {
		t.Fatalf("additional reply source=%q body=%q", source, body)
	}
}

func TestUDPOverTCPChainPreservesDatagramBoundaries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := target.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = target.WriteTo(buf[:n], addr)
		}
	}()

	tcpSvc, err := New(Config{
		LocalAddrs:  []string{"127.0.0.1:0"},
		LocalType:   "tcp",
		ParentAddrs: []string{target.LocalAddr().String()},
		ParentType:  "udp",
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tcpSvc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer tcpSvc.Stop()

	udpListen := freeUDPListenAddr(t)
	udpSvc, err := svcudp.New(svcudp.Config{
		LocalAddrs:  []string{udpListen},
		ParentAddrs: []string{tcpSvc.lners[0].Addr().String()},
		ParentType:  "tcp",
		Timeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := udpSvc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer udpSvc.Stop()

	client, err := net.Dial("udp", udpListen)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	payloads := [][]byte{
		[]byte("a"),
		[]byte("second-datagram"),
		make([]byte, 4097),
		{},
		[]byte("tail"),
	}
	for i := range payloads[2] {
		payloads[2][i] = byte(i % 251)
	}
	for i, payload := range payloads {
		if _, err := client.Write(payload); err != nil {
			t.Fatalf("write datagram %d: %v", i, err)
		}
		buf := make([]byte, len(payload)+1)
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("read datagram %d: %v", i, err)
		}
		if n != len(payload) || string(buf[:n]) != string(payload) {
			t.Fatalf("datagram %d changed: got %d bytes, want %d", i, n, len(payload))
		}
	}
}

func freeUDPListenAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(fmt.Errorf("reserve UDP address: %w", err))
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}
