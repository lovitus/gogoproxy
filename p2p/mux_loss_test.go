package p2p

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

func TestMuxRecoversWhenListenerMissesInitialPunches(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	relay, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var peers [2]*Puncher
	var endpoints [2]netip.AddrPort
	for i := range peers {
		p, err := Prepare(0)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		peers[i] = p
		endpoints[i] = netip.AddrPortFrom(loopback, p.conn.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	}
	forwardedLatePunch := make(chan struct{})
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		var packet [65535]byte
		var dropped, started, recovered bool
		for {
			n, from, err := relay.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			to := endpoints[0]
			switch from {
			case endpoints[0]:
				to = endpoints[1]
				if string(packet[:n]) == "punching" {
					if !started {
						dropped = true
						continue
					}
					if dropped && !recovered {
						recovered = true
						close(forwardedLatePunch)
					}
				} else {
					started = true
				}
			case endpoints[1]:
			default:
				continue
			}
			if _, err := relay.WriteToUDPAddrPort(packet[:n], to); err != nil {
				return
			}
		}
	}()
	defer func() {
		_ = relay.Close()
		<-relayDone
	}()
	type result struct {
		index   int
		session *MuxSession
		stream  *smux.Stream
		err     error
	}
	opened := make(chan result, len(peers))
	for i, p := range peers {
		go func() {
			session, stream, err := p.OpenMuxSession(ctx, relay.LocalAddr().String(), key, i == 0, 4*time.Second)
			opened <- result{i, session, stream, err}
		}()
	}
	var streams [2]*smux.Stream
	for range peers {
		r := <-opened
		if r.err != nil {
			t.Errorf("peer %d did not establish a direct stream: %v", r.index, r.err)
			continue
		}
		defer r.session.Close()
		streams[r.index] = r.stream
	}
	if t.Failed() {
		return
	}
	select {
	case <-forwardedLatePunch:
	default:
		t.Fatal("direct session succeeded without exercising directional punch loss")
	}
	deadline, _ := ctx.Deadline()
	for i, s := range streams {
		_ = s.SetDeadline(deadline)
		var payload [63]byte
		if _, err := rand.Read(payload[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write(payload[:]); err != nil {
			t.Fatal(err)
		}
		other := streams[1-i]
		_ = other.SetReadDeadline(deadline)
		var received [63]byte
		if _, err := io.ReadFull(other, received[:]); err != nil || received != payload {
			t.Fatalf("wrong payload from peer %d, read error %v", i, err)
		}
	}
}
