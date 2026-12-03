// Package trojan implements the Trojan proxy protocol client.
//
// Protocol: TLS -> SHA224(password)+CRLF+command+SOCKS5-addr+CRLF+payload.
// See https://trojan-gfw.github.io/trojan/protocol.html
package trojan

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
)

// DialTLS connects to the Trojan server at addr using TLS, authenticates with
// password, and opens a tunnel to target. Returns a net.Conn that is already
// positioned at the payload stream.
func DialTLS(tlsConn net.Conn, target, password string) error {
	if tlsConn == nil {
		return fmt.Errorf("trojan: nil connection")
	}
	hash := sha256.Sum224([]byte(password))
	hexHash := hex.EncodeToString(hash[:])

	header, err := buildHeader(hexHash, target)
	if err != nil {
		return err
	}
	return writeFull(tlsConn, header)
}

// NewTLSConfig creates a minimal TLS config for connecting to a Trojan server.
func NewTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: false, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}
}

// buildHeader constructs the Trojan request header.
// Format: hexHash + CRLF + SOCKS5-addr-bytes + CRLF
func buildHeader(hexHash, target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("trojan: invalid target %q: %w", target, err)
	}
	portValue, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("trojan: invalid port %q: %w", portStr, err)
	}
	if portValue == 0 {
		return nil, fmt.Errorf("trojan: invalid port %q", portStr)
	}
	port := uint16(portValue)

	// Encode address in SOCKS5 format.
	var addrBuf []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addrBuf = append(addrBuf, 0x01) // IPv4
			addrBuf = append(addrBuf, ip4...)
		} else {
			addrBuf = append(addrBuf, 0x04) // IPv6
			addrBuf = append(addrBuf, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("trojan: invalid domain length %d", len(host))
		}
		addrBuf = append(addrBuf, 0x03) // domain
		addrBuf = append(addrBuf, byte(len(host)))
		addrBuf = append(addrBuf, []byte(host)...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, port)
	addrBuf = append(addrBuf, portBuf...)

	// cmd=0x01 (CONNECT)
	var hdr []byte
	hdr = append(hdr, []byte(hexHash)...)
	hdr = append(hdr, '\r', '\n')
	hdr = append(hdr, 0x01) // CONNECT
	hdr = append(hdr, addrBuf...)
	hdr = append(hdr, '\r', '\n')
	return hdr, nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
