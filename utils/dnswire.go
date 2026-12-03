package utils

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// ExchangeDirectDNS asks a particular resolver, retrying a truncated UDP
// answer over TCP to the same endpoint within the original query deadline.
func ExchangeDirectDNS(ctx context.Context, query []byte, server string, timeout time.Duration, interfaceName string) ([]byte, error) {
	dial := (&net.Dialer{}).DialContext
	if interfaceName != "" {
		ip, err := InterfaceLocalIP(interfaceName, server)
		if err != nil {
			return nil, err
		}
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			if network == "udp" {
				d.LocalAddr = &net.UDPAddr{IP: ip}
			} else {
				d.LocalAddr = &net.TCPAddr{IP: ip}
			}
			return d.DialContext(ctx, network, addr)
		}
	}
	return exchangeDirectDNS(ctx, query, server, timeout, dial)
}

func exchangeDirectDNS(ctx context.Context, query []byte, server string, timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, fmt.Errorf("invalid DNS query size %d", len(query))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	exchange := func(network string) ([]byte, error) {
		c, err := dial(ctx, network, server)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		if err := c.SetDeadline(deadline); err != nil {
			return nil, err
		}
		if network == "udp" {
			return exchangeDNSDatagram(c, query)
		}
		return ExchangeDNSStream(c, c, query)
	}
	resp, err := exchange("udp")
	if err == nil && resp[2]&0x02 != 0 {
		resp, err = exchange("tcp")
	}
	return resp, err
}

// exchangeDNSDatagram uses a connected UDP socket with a caller-set deadline.
// An unrelated datagram does not consume the outstanding query.
func exchangeDNSDatagram(conn net.Conn, query []byte) ([]byte, error) {
	if n, err := conn.Write(query); err != nil {
		return nil, err
	} else if n != len(query) {
		return nil, io.ErrShortWrite
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if matchDNSResponse(query, buf[:n]) == nil {
			return buf[:n], nil
		}
	}
}

// ExchangeDNSStream performs one DNS-over-TCP exchange. A proxy handshake may
// have already buffered some reply bytes in r.
func ExchangeDNSStream(r io.Reader, w io.Writer, query []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, fmt.Errorf("invalid DNS query size %d", len(query))
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if err := WriteFull(w, append(frame, query...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	if _, err := io.ReadFull(r, resp); err != nil {
		return nil, err
	}
	if err := matchDNSResponse(query, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// UnpackDNSQuestion preserves label boundaries in the presentation name and
// requires both fixed-width fields, even at the end of a truncated packet.
func UnpackDNSQuestion(packet []byte, off int) (dns.Question, int, error) {
	if off < 0 {
		return dns.Question{}, off, dns.ErrBuf
	}
	name, end, err := dns.UnpackDomainName(packet, off)
	if err != nil {
		return dns.Question{}, end, err
	}
	if len(packet)-end < 4 {
		return dns.Question{}, end, dns.ErrBuf
	}
	q := dns.Question{
		Name:   name,
		Qtype:  binary.BigEndian.Uint16(packet[end:]),
		Qclass: binary.BigEndian.Uint16(packet[end+2:]),
	}
	return q, end + 4, nil
}

// UnpackDNSMessage checks the declared section counts as well as record data.
// The DNS library deliberately accepts some short messages for diagnostic use.
func UnpackDNSMessage(packet []byte, msg *dns.Msg) error {
	if err := msg.Unpack(packet); err != nil {
		return err
	}
	if len(msg.Question) != int(binary.BigEndian.Uint16(packet[4:])) ||
		len(msg.Answer) != int(binary.BigEndian.Uint16(packet[6:])) ||
		len(msg.Ns) != int(binary.BigEndian.Uint16(packet[8:])) ||
		len(msg.Extra) != int(binary.BigEndian.Uint16(packet[10:])) {
		return fmt.Errorf("incomplete DNS message sections")
	}
	// An omitted final QCLASS can unpack as zero. It is also possible to
	// explicitly encode zero, so check the wire width in this case.
	if n := len(msg.Question); n > 0 && msg.Question[n-1].Qclass == 0 {
		var parser dnsmessage.Parser
		if _, err := parser.Start(packet); err != nil {
			return err
		}
		return parser.SkipAllQuestions()
	}
	return nil
}

func matchDNSResponse(query, response []byte) error {
	var request, reply dnsmessage.Parser
	qh, err := request.Start(query)
	if err != nil {
		return err
	}
	rh, err := reply.Start(response)
	if err != nil {
		return err
	}
	if qh.Response || !rh.Response || qh.ID != rh.ID || qh.OpCode != rh.OpCode {
		return fmt.Errorf("DNS response header does not match query")
	}
	count := binary.BigEndian.Uint16(query[4:])
	if count != binary.BigEndian.Uint16(response[4:]) {
		return fmt.Errorf("DNS response question count does not match query")
	}
	qoff, roff := 12, 12
	for range count {
		q, nextQ, err := UnpackDNSQuestion(query, qoff)
		if err != nil {
			return fmt.Errorf("read DNS query question: %w", err)
		}
		r, nextR, err := UnpackDNSQuestion(response, roff)
		if err != nil {
			return fmt.Errorf("read DNS response question: %w", err)
		}
		if q.Qtype != r.Qtype || q.Qclass != r.Qclass || !strings.EqualFold(q.Name, r.Name) {
			return fmt.Errorf("DNS response question does not match query")
		}
		qoff, roff = nextQ, nextR
	}
	if rh.Truncated {
		return nil
	}
	var decoded dns.Msg
	return UnpackDNSMessage(response, &decoded)
}
