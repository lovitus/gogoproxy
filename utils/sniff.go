package utils

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const maxSniffedClientHelloSize = 1 << 20
const MaxPeekClientHello = 256 << 10

// PeekTLSClientHello leaves record bytes in br for the origin or the next
// protocol detector. A complete header distinguishes TLS from a random SS IV.
func PeekTLSClientHello(br *bufio.Reader) (host string, tls bool, err error) {
	first, err := br.Peek(1)
	if err != nil || first[0] != 0x16 {
		return "", false, err
	}
	hdr, err := br.Peek(6)
	if err != nil {
		return "", false, err
	}
	if hdr[1] != 3 || hdr[2] > 3 || hdr[5] != 1 {
		return "", false, nil
	}

	var helloHeader [4]byte
	wireBytes, payloadBytes := 0, 0
	for wireBytes+5 <= MaxPeekClientHello {
		raw, err := br.Peek(wireBytes + 5)
		if err != nil {
			return "", true, err
		}
		record := raw[wireBytes:]
		size := int(binary.BigEndian.Uint16(record[3:5]))
		end := wireBytes + 5 + size
		if record[0] != 0x16 || record[1] != 3 || record[2] > 3 || size == 0 || size > 1<<14 || end > MaxPeekClientHello {
			return "", true, fmt.Errorf("invalid TLS handshake record")
		}
		raw, err = br.Peek(end)
		if err != nil {
			return "", true, err
		}
		if payloadBytes < len(helloHeader) {
			copy(helloHeader[payloadBytes:], raw[wireBytes+5:end])
		}
		payloadBytes += size
		wireBytes = end
		if payloadBytes >= len(helloHeader) {
			helloLen := int(helloHeader[1])<<16 | int(helloHeader[2])<<8 | int(helloHeader[3])
			if helloLen+4 > MaxPeekClientHello-5 {
				break
			}
			if payloadBytes >= helloLen+4 {
				host, _ := SniffTLSClientHello(raw)
				return host, true, nil
			}
		}
	}
	return "", true, fmt.Errorf("TLS ClientHello exceeds %d bytes", MaxPeekClientHello)
}

func SniffDomain(data []byte) string {
	if host := sniffHTTPHost(data); host != "" {
		return host
	}
	host, _ := SniffTLSClientHello(data)
	return sanitizeHTTPHost(host)
}

func sniffHTTPHost(data []byte) string {
	if len(data) < 7 || !looksLikeHTTPMethod(data) {
		return ""
	}
	end := bytes.Index(data, []byte("\r\n\r\n"))
	if end < 0 {
		return ""
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(data[:end+4])))
	if err != nil {
		return ""
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	return sanitizeHTTPHost(host)
}

func looksLikeHTTPMethod(data []byte) bool {
	for _, method := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "} {
		if bytes.HasPrefix(data, []byte(method)) {
			return true
		}
	}
	return false
}

// SniffTLSClientHello extracts SNI from one or more complete TLS handshake
// records. complete reports whether the full ClientHello was available, even
// when it did not contain SNI.
func SniffTLSClientHello(data []byte) (host string, complete bool) {
	var handshake []byte
	for len(data) >= 5 {
		if data[0] != 0x16 {
			return "", clientHelloComplete(handshake)
		}
		recordLen := int(binary.BigEndian.Uint16(data[3:5]))
		if recordLen == 0 || len(data) < 5+recordLen {
			return "", false
		}
		if len(handshake) > maxSniffedClientHelloSize-recordLen {
			return "", true
		}
		handshake = append(handshake, data[5:5+recordLen]...)
		if len(handshake) >= 4 {
			helloLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if helloLen > maxSniffedClientHelloSize-4 {
				return "", true
			}
			if len(handshake) >= helloLen+4 {
				return parseTLSClientHello(handshake[:helloLen+4]), true
			}
		}
		data = data[5+recordLen:]
	}
	return "", false
}

func clientHelloComplete(handshake []byte) bool {
	if len(handshake) < 4 {
		return false
	}
	helloLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	return helloLen <= maxSniffedClientHelloSize-4 && len(handshake) >= helloLen+4
}

func parseTLSClientHello(hello []byte) string {
	if len(hello) < 42 || hello[0] != 0x01 {
		return ""
	}
	helloLen := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
	if helloLen+4 > len(hello) {
		return ""
	}
	p := 4 + 2 + 32
	if p >= len(hello) {
		return ""
	}
	sessionLen := int(hello[p])
	p += 1 + sessionLen
	if p+2 > len(hello) {
		return ""
	}
	cipherLen := int(binary.BigEndian.Uint16(hello[p : p+2]))
	p += 2 + cipherLen
	if p >= len(hello) {
		return ""
	}
	compressionLen := int(hello[p])
	p += 1 + compressionLen
	if p+2 > len(hello) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(hello[p : p+2]))
	p += 2
	end := p + extLen
	if end > len(hello) {
		return ""
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(hello[p : p+2])
		l := int(binary.BigEndian.Uint16(hello[p+2 : p+4]))
		p += 4
		if p+l > end {
			return ""
		}
		if typ == 0 {
			return parseSNIExtension(hello[p : p+l])
		}
		p += l
	}
	return ""
}

func parseSNIExtension(ext []byte) string {
	if len(ext) < 5 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	p := 2
	end := p + listLen
	if end > len(ext) {
		return ""
	}
	for p+3 <= end {
		nameType := ext[p]
		nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
		p += 3
		if p+nameLen > end {
			return ""
		}
		if nameType == 0 {
			name := strings.TrimSpace(string(ext[p : p+nameLen]))
			if name != "" && net.ParseIP(name) == nil {
				if normalized, err := normalizeDNSName(name); err == nil {
					return normalized
				}
			}
		}
		p += nameLen
	}
	return ""
}

func sanitizeHTTPHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.ContainsAny(host, "\x00\r\n") {
		return ""
	}
	if name, port, err := net.SplitHostPort(host); err == nil {
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		if portErr != nil || portNumber == 0 {
			return ""
		}
		if normalized, err := normalizeDNSName(name); err == nil {
			return net.JoinHostPort(normalized, port)
		}
		if ip := net.ParseIP(name); ip != nil {
			return net.JoinHostPort(ip.String(), port)
		}
		return ""
	}
	if normalized, err := normalizeDNSName(host); err == nil {
		return normalized
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}
