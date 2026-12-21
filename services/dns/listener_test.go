package dns

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDNSTCPListenerLifecycle(t *testing.T) {
	svc, err := New(Config{LocalAddrs: []string{"127.0.0.1:0"}, DefaultMode: "direct",
		HostsFile: "str://192.0.2.61 stream.test", Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Stop)
	address := svc.listeners[0].LocalAddr().String()
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", address, 3*time.Second)
		if err != nil {
			t.Fatalf("TCP DNS on advertised UDP address %s: %v", address, err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	client, partial := dial(), dial()
	query := testDNSQuery("stream.test", mdns.TypeA)
	var pipeline []byte
	for _, id := range []uint16{101, 202} {
		binary.BigEndian.PutUint16(query, id)
		pipeline = binary.BigEndian.AppendUint16(pipeline, uint16(len(query)))
		pipeline = append(pipeline, query...)
	}
	if _, err := partial.Write(pipeline[:3]); err != nil {
		t.Fatal(err)
	}
	// Split the length field, then pipeline two queries before reading either reply.
	for _, fragment := range [][]byte{pipeline[:1], pipeline[1:]} {
		if _, err := client.Write(fragment); err != nil {
			t.Fatal(err)
		}
	}
	stream := &mdns.Conn{Conn: client}
	missing := map[uint16]bool{101: true, 202: true}
	for range 2 {
		reply, err := stream.ReadMsg()
		if err != nil {
			t.Fatal(err)
		}
		if !missing[reply.Id] || !reply.Response || reply.Rcode != mdns.RcodeSuccess ||
			len(reply.Question) != 1 || reply.Question[0].Name != "stream.test." || len(reply.Answer) != 1 {
			t.Fatalf("unexpected TCP DNS response: %v", reply)
		}
		if a, ok := reply.Answer[0].(*mdns.A); !ok || a.A.String() != "192.0.2.61" {
			t.Fatalf("wrong hosts answer: %v", reply.Answer)
		}
		delete(missing, reply.Id)
	}
	stopped := make(chan struct{})
	go func() {
		svc.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop waited for the client to finish a DNS frame or close its session")
	}
	var b [1]byte
	for _, conn := range []net.Conn{partial, client} {
		if _, err := conn.Read(b[:]); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("TCP DNS peer still open after Stop: %v", err)
		}
	}
}

func TestDNSListenerBindRollback(t *testing.T) {
	for _, busy := range []string{"tcp", "udp"} {
		t.Run(busy, func(t *testing.T) {
			reservePair := func() (io.Closer, io.Closer, string) {
				t.Helper()
				for range 100 {
					tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						continue
					}
					address := tcpListener.Addr().String()
					udpPacket, err := net.ListenPacket("udp4", address)
					if err == nil {
						return tcpListener, udpPacket, address
					}
					_ = tcpListener.Close()
				}
				t.Fatal("could not reserve a TCP and UDP port pair")
				return nil, nil, ""
			}
			reserve := func(network, address string) (io.Closer, string) {
				t.Helper()
				if network == "tcp" {
					ln, err := net.Listen("tcp4", address)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { ln.Close() })
					return ln, ln.Addr().String()
				}
				pc, err := net.ListenPacket("udp4", address)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { pc.Close() })
				return pc, pc.LocalAddr().String()
			}
			firstTCP, firstUDP, firstAddress := reservePair()
			secondTCP, secondUDP, blocked := reservePair()
			if busy == "tcp" {
				defer secondTCP.Close()
				secondUDP.Close()
			} else {
				defer secondUDP.Close()
				secondTCP.Close()
			}
			firstTCP.Close()
			firstUDP.Close()
			svc, err := New(Config{LocalAddrs: []string{firstAddress, blocked}, DefaultMode: "direct"})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Stop()
			if err := svc.Start(t.Context()); !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatalf("starting with %s occupied at %s returned %v", busy, blocked, err)
			}
			// No socket acquired during startup may survive rollback.
			for _, network := range []string{"tcp", "udp"} {
				reserve(network, firstAddress)
				if network != busy {
					reserve(network, blocked)
				}
			}
		})
	}
}
