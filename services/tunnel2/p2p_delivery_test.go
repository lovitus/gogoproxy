package tunnel2

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"goproxy/p2p"
)

func TestP2PFinalTCPReplySurvivesPacketLoss(t *testing.T) {
	const timeout = 4 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 2*timeout)
	defer cancel()
	router, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	var peers [2]*p2p.Puncher
	var addresses [2]netip.AddrPort
	for i := range peers {
		peers[i], err = p2p.Prepare(0)
		if err != nil {
			t.Fatal(err)
		}
		defer peers[i].Close()
		addresses[i] = netip.MustParseAddrPort(peers[i].AdvertiseAddr(router.LocalAddr().String()))
	}
	var replyPackets atomic.Int32
	routingDone := make(chan struct{})
	go func() {
		defer close(routingDone)
		var packet [2048]byte
		for {
			n, src, err := router.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			var dest netip.AddrPort
			switch src {
			case addresses[0]:
				// The punch tokens are shorter. The origin speaks first, so the
				// first KCP datagram in this direction carries its final reply.
				if n > 32 && replyPackets.Add(1) == 1 {
					continue
				}
				dest = addresses[1]
			case addresses[1]:
				dest = addresses[0]
			default:
				continue
			}
			if _, err := router.WriteToUDPAddrPort(packet[:n], dest); err != nil {
				return
			}
		}
	}()
	defer func() { _ = router.Close(); <-routingDone }()

	type result struct {
		conn net.Conn
		err  error
	}
	ready := make(chan result, 1)
	go func() {
		conn, err := peers[0].PunchKCP(router.LocalAddr().String(), "fixture", 31, timeout)
		ready <- result{conn, err}
	}()
	entry, entryErr := peers[1].PunchKCP(router.LocalAddr().String(), "fixture", 31, timeout)
	target := <-ready
	if target.conn != nil {
		defer target.conn.Close()
	}
	if entry != nil {
		defer entry.Close()
	}
	if target.err != nil || entryErr != nil {
		t.Fatalf("direct setup: target=%v entry=%v", target.err, entryErr)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	outbound, err := net.DialTimeout("tcp4", listener.Addr().String(), timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer outbound.Close()
	origin, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayTCP(ctx, target.conn, outbound)
	}()
	defer func() { cancel(); <-done }()

	var reply, received [127]byte
	rand.Read(reply[:])
	if _, err := origin.Write(reply[:]); err != nil {
		t.Fatal(err)
	}
	if err := origin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := entry.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(entry, received[:]); err != nil || received != reply {
		t.Fatalf("final TCP reply after origin close: packets=%d err=%v", replyPackets.Load(), err)
	}
	if replyPackets.Load() < 2 {
		t.Fatal("reply arrived without exercising packet loss")
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("relay failed to close after delivery")
	}
}
