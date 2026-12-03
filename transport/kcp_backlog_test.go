//go:build !kcp_no_snmp

package transport

import (
	"net"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

func TestKCPListenerClosesUnacceptedSession(t *testing.T) {
	before := kcp.DefaultSnmp.Copy().CurrEstab
	ln, err := kcp.ListenWithOptions("127.0.0.1:0", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	sender, err := net.DialUDP("udp4", nil, ln.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if err := sender.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	peer := kcp.NewKCP(37, func(data []byte, size int) {
		if _, err := sender.Write(data[:size]); err != nil {
			t.Fatal(err)
		}
	})
	peer.NoDelay(1, 10, 0, 1)
	if peer.Send([]byte("pending accept")) != 0 {
		t.Fatal("peer could not queue the request")
	}
	peer.Update()
	var ack [1500]byte
	n, err := sender.Read(ack[:])
	if err != nil {
		t.Fatal(err)
	}
	if peer.Input(ack[:n], kcp.IKCP_PACKET_REGULAR, false) != 0 || peer.WaitSnd() != 0 {
		t.Fatal("listener did not acknowledge the request")
	}
	if got := kcp.DefaultSnmp.Copy().CurrEstab; got != before+1 {
		t.Fatalf("established sessions with one pending accept = %d, want %d", got, before+1)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if got := kcp.DefaultSnmp.Copy().CurrEstab; got != before {
		t.Fatalf("established sessions after close = %d, want %d", got, before)
	}
}
