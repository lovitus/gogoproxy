package socksudp

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestDialAssociationRoundTrip(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()

	serverErr := make(chan error, 2)
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(conn, greeting); err != nil {
			serverErr <- err
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			serverErr <- err
			return
		}
		request := make([]byte, 10)
		if _, err := io.ReadFull(conn, request); err != nil {
			serverErr <- err
			return
		}
		port := udp.LocalAddr().(*net.UDPAddr).Port
		reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(port))
		if _, err := conn.Write(reply); err != nil {
			serverErr <- err
			return
		}
		one := make([]byte, 1)
		_, err = conn.Read(one)
		if err != nil && err != io.EOF {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()
	go func() {
		packet := make([]byte, 65535)
		n, addr, err := udp.ReadFrom(packet)
		if err != nil {
			serverErr <- err
			return
		}
		target, payload, err := SplitDatagram(packet[:n])
		if err != nil {
			serverErr <- err
			return
		}
		if target != "example.com:53" || string(payload) != "query" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		header, _ := BuildHeader(target)
		_, err = udp.WriteTo(append(header, []byte("answer")...), addr)
		serverErr <- err
	}()

	association, err := DialAssociation(t.Context(), tcp.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := association.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := association.WriteTo([]byte("query"), "example.com:53"); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 64)
	n, target, err := association.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:53" || string(response[:n]) != "answer" {
		t.Fatalf("response target=%q payload=%q", target, response[:n])
	}
	if err := association.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	}
}

func TestDialAssociationRejectsMalformedReplies(t *testing.T) {
	tests := []struct {
		name  string
		reply []byte
	}{
		{name: "version", reply: []byte{0x04, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53}},
		{name: "reserved", reply: []byte{0x05, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53}},
		{name: "zero relay port", reply: []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				greeting := make([]byte, 3)
				if _, err := io.ReadFull(conn, greeting); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				request := make([]byte, 10)
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				_, _ = conn.Write(test.reply)
			}()
			if association, err := DialAssociation(t.Context(), listener.Addr().String(), time.Second); err == nil {
				_ = association.Close()
				t.Fatal("accepted malformed UDP ASSOCIATE reply")
			}
			<-serverDone
		})
	}
}
