package ss

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5" //nolint:gosec
	"crypto/rand"
	"crypto/rc4" //nolint:gosec
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	legacychacha "github.com/aead/chacha20"
	"github.com/shadowsocks/go-shadowsocks2/shadowaead"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20/salsa"
)

type CipherSpec struct {
	Method string
	Key    []byte
	IVLen  int
	AEAD   shadowaead.Cipher
}

func NewCipherSpec(method, password string) (CipherSpec, error) {
	method = strings.ToLower(strings.TrimSpace(method))
	if keyLen, ok := aeadKeySize(method); ok {
		key := evpBytesToKey(password, keyLen)
		aead, err := newAEADCipher(method, key)
		if err != nil {
			return CipherSpec{}, err
		}
		return CipherSpec{Method: method, Key: key, AEAD: aead}, nil
	}
	keyLen, ivLen, err := methodSizes(method)
	if err != nil {
		return CipherSpec{}, err
	}
	return CipherSpec{Method: method, Key: evpBytesToKey(password, keyLen), IVLen: ivLen}, nil
}

func Supported(method string) bool {
	method = strings.ToLower(strings.TrimSpace(method))
	if _, ok := aeadKeySize(method); ok {
		return true
	}
	_, _, err := methodSizes(method)
	return err == nil
}

func WrapClientConn(conn net.Conn, spec CipherSpec) (net.Conn, error) {
	if conn == nil {
		return nil, fmt.Errorf("ss: nil connection")
	}
	if err := validateCipherSpec(spec); err != nil {
		return nil, err
	}
	if spec.AEAD != nil {
		return &aeadConn{Conn: shadowaead.NewConn(conn, spec.AEAD), raw: conn}, nil
	}
	return &Conn{Conn: conn, spec: spec}, nil
}

func WrapServerConn(conn net.Conn, spec CipherSpec) (net.Conn, error) {
	return WrapClientConn(conn, spec)
}

// WrapGoProxyStream implements the legacy v15.2 transport cipher. Its IV is
// the key prefix in both directions. Shadowsocks has a separate random-IV wire
// format and continues to use WrapClientConn and WrapServerConn.
func WrapGoProxyStream(conn net.Conn, spec CipherSpec) (net.Conn, error) {
	if err := validateCipherSpec(spec); err != nil {
		return nil, err
	}
	if conn == nil || spec.AEAD != nil || spec.IVLen > len(spec.Key) {
		return nil, fmt.Errorf("invalid GoProxy stream cipher")
	}
	iv := spec.Key[:spec.IVLen]
	in, err := newStream(spec, iv, false)
	if err != nil {
		return nil, err
	}
	out, err := newStream(spec, iv, true)
	if err != nil {
		return nil, err
	}
	return &Conn{
		Conn: conn, spec: spec,
		r: &cipher.StreamReader{S: in, R: conn},
		w: &cipher.StreamWriter{S: out, W: conn},
	}, nil
}

func WrapPacketConn(pc net.PacketConn, spec CipherSpec) (net.PacketConn, error) {
	if pc == nil {
		return nil, fmt.Errorf("ss: nil packet connection")
	}
	if err := validateCipherSpec(spec); err != nil {
		return nil, err
	}
	if spec.AEAD != nil {
		return shadowaead.NewPacketConn(pc, spec.AEAD), nil
	}
	return &legacyPacketConn{PacketConn: pc, spec: spec}, nil
}

type Conn struct {
	net.Conn
	spec    CipherSpec
	readMu  sync.Mutex
	writeMu sync.Mutex
	readIV  []byte
	ivRead  int
	writeErr error
	r       *cipher.StreamReader
	w       *cipher.StreamWriter
}

type aeadConn struct {
	net.Conn
	raw net.Conn
}

func (c *aeadConn) CloseWrite() error { return closeWrite(c.raw) }
func (c *Conn) CloseWrite() error     { return closeWrite(c.Conn) }

func closeWrite(conn net.Conn) error {
	if writer, ok := conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.r == nil {
		if c.readIV == nil {
			c.readIV = make([]byte, c.spec.IVLen)
		}
		n, err := io.ReadFull(c.Conn, c.readIV[c.ivRead:])
		c.ivRead += n
		if err != nil {
			return 0, err
		}
		stream, err := newStream(c.spec, c.readIV, false)
		if err != nil {
			return 0, err
		}
		reader := cipher.StreamReader{S: stream, R: c.Conn}
		c.r = &reader
		c.readIV = nil
	}
	return c.r.Read(p)
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.w == nil {
		iv := make([]byte, c.spec.IVLen)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return 0, err
		}
		if err := writeFull(c.Conn, iv); err != nil {
			c.writeErr = err
			return 0, err
		}
		stream, err := newStream(c.spec, iv, true)
		if err != nil {
			return 0, err
		}
		writer := cipher.StreamWriter{S: stream, W: c.Conn}
		c.w = &writer
	}
	n, err := c.w.Write(p)
	if n != len(p) {
		// StreamWriter has already advanced the cipher for all of p.
		// Retrying the suffix with that state would corrupt the stream.
		if err == nil {
			err = io.ErrShortWrite
		}
		c.writeErr = err
	}
	return n, err
}

type legacyPacketConn struct {
	net.PacketConn
	spec CipherSpec
}

func (c *legacyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	const maxUDPPayload = 65507
	if len(p) > maxUDPPayload-c.spec.IVLen {
		return 0, fmt.Errorf("ss UDP payload too large: %d", len(p))
	}
	iv := make([]byte, c.spec.IVLen)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return 0, err
	}
	stream, err := newStream(c.spec, iv, true)
	if err != nil {
		return 0, err
	}
	packet := make([]byte, len(iv)+len(p))
	copy(packet, iv)
	stream.XORKeyStream(packet[len(iv):], p)
	n, err := c.PacketConn.WriteTo(packet, addr)
	if err != nil {
		return 0, err
	}
	if n != len(packet) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *legacyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	packet := make([]byte, len(p)+c.spec.IVLen)
	n, addr, err := c.PacketConn.ReadFrom(packet)
	if err != nil {
		return 0, addr, err
	}
	if n < c.spec.IVLen {
		return 0, addr, io.ErrUnexpectedEOF
	}
	body := packet[c.spec.IVLen:n]
	if len(body) > len(p) {
		return 0, addr, io.ErrShortBuffer
	}
	stream, err := newStream(c.spec, packet[:c.spec.IVLen], false)
	if err != nil {
		return 0, addr, err
	}
	stream.XORKeyStream(p[:len(body)], body)
	return len(body), addr, nil
}

func WriteAddr(w io.Writer, target string) error {
	req, err := AddrBytes(target)
	if err != nil {
		return err
	}
	return writeFull(w, req)
}

func AddrBytes(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	if port == 0 {
		return nil, fmt.Errorf("invalid ss target port 0")
	}
	var req []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("ss target host length out of range: %d", len(host))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))
	return req, nil
}

func ReadAddr(r io.Reader) (string, error) {
	atyp := make([]byte, 1)
	if _, err := io.ReadFull(r, atyp); err != nil {
		return "", err
	}
	var host string
	switch atyp[0] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		if l[0] == 0 {
			return "", fmt.Errorf("empty ss domain")
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", fmt.Errorf("unknown ss atyp %d", atyp[0])
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", err
	}
	port := int(p[0])<<8 | int(p[1])
	if port == 0 {
		return "", fmt.Errorf("invalid ss target port 0")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func validateCipherSpec(spec CipherSpec) error {
	if keyLen, ok := aeadKeySize(spec.Method); ok {
		if spec.AEAD == nil {
			return fmt.Errorf("ss: AEAD cipher %q is not initialized", spec.Method)
		}
		if len(spec.Key) != keyLen {
			return fmt.Errorf("ss: invalid key length %d for %q", len(spec.Key), spec.Method)
		}
		return nil
	}
	keyLen, ivLen, err := methodSizes(spec.Method)
	if err != nil {
		return err
	}
	if spec.AEAD != nil {
		return fmt.Errorf("ss: unexpected AEAD cipher for stream method %q", spec.Method)
	}
	if len(spec.Key) != keyLen || spec.IVLen != ivLen {
		return fmt.Errorf("ss: invalid cipher parameters for %q", spec.Method)
	}
	return nil
}

func SplitPacket(pkt []byte) (target string, payload []byte, err error) {
	r := bytes.NewReader(pkt)
	target, err = ReadAddr(r)
	if err != nil {
		return "", nil, err
	}
	payload = pkt[len(pkt)-r.Len():]
	return target, payload, nil
}

func PacketWithAddr(target string, payload []byte) ([]byte, error) {
	addr, err := AddrBytes(target)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(addr)+len(payload))
	out = append(out, addr...)
	out = append(out, payload...)
	return out, nil
}

func methodSizes(method string) (keyLen, ivLen int, err error) {
	switch method {
	case "aes-128-cfb", "aes-128-ctr":
		return 16, aes.BlockSize, nil
	case "aes-192-cfb", "aes-192-ctr":
		return 24, aes.BlockSize, nil
	case "aes-256-cfb", "aes-256-ctr":
		return 32, aes.BlockSize, nil
	case "bf-cfb":
		return 16, blowfish.BlockSize, nil
	case "cast5-cfb":
		return 16, cast5.BlockSize, nil
	case "des-cfb":
		return 8, des.BlockSize, nil
	case "rc4-md5":
		return 16, 16, nil
	case "rc4-md5-6":
		return 16, 6, nil
	case "chacha20":
		return 32, 8, nil
	case "chacha20-ietf":
		return 32, 12, nil
	case "salsa20":
		return 32, 8, nil
	case "xchacha20":
		return 32, chacha20.NonceSizeX, nil
	default:
		return 0, 0, fmt.Errorf("unsupported ss method %q", method)
	}
}

func aeadKeySize(method string) (int, bool) {
	switch method {
	case "aes-128-gcm":
		return 16, true
	case "aes-192-gcm":
		return 24, true
	case "aes-256-gcm":
		return 32, true
	case "chacha20-ietf-poly1305":
		return 32, true
	default:
		return 0, false
	}
}

func newAEADCipher(method string, key []byte) (shadowaead.Cipher, error) {
	switch method {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm":
		return shadowaead.AESGCM(key)
	case "chacha20-ietf-poly1305":
		return shadowaead.Chacha20Poly1305(key)
	default:
		return nil, fmt.Errorf("unsupported ss aead method %q", method)
	}
}

func newStream(spec CipherSpec, iv []byte, encrypt bool) (cipher.Stream, error) {
	switch spec.Method {
	case "aes-128-cfb", "aes-192-cfb", "aes-256-cfb":
		block, err := aes.NewCipher(spec.Key)
		if err != nil {
			return nil, err
		}
		if encrypt {
			return cipher.NewCFBEncrypter(block, iv), nil
		}
		return cipher.NewCFBDecrypter(block, iv), nil
	case "aes-128-ctr", "aes-192-ctr", "aes-256-ctr":
		block, err := aes.NewCipher(spec.Key)
		if err != nil {
			return nil, err
		}
		return cipher.NewCTR(block, iv), nil
	case "bf-cfb":
		block, err := blowfish.NewCipher(spec.Key)
		if err != nil {
			return nil, err
		}
		if encrypt {
			return cipher.NewCFBEncrypter(block, iv), nil
		}
		return cipher.NewCFBDecrypter(block, iv), nil
	case "cast5-cfb":
		block, err := cast5.NewCipher(spec.Key)
		if err != nil {
			return nil, err
		}
		if encrypt {
			return cipher.NewCFBEncrypter(block, iv), nil
		}
		return cipher.NewCFBDecrypter(block, iv), nil
	case "des-cfb":
		block, err := des.NewCipher(spec.Key)
		if err != nil {
			return nil, err
		}
		if encrypt {
			return cipher.NewCFBEncrypter(block, iv), nil
		}
		return cipher.NewCFBDecrypter(block, iv), nil
	case "rc4-md5", "rc4-md5-6":
		sum := md5.Sum(append(append([]byte{}, spec.Key...), iv...)) //nolint:gosec
		return rc4.NewCipher(sum[:])
	case "chacha20":
		return legacychacha.NewCipher(iv, spec.Key)
	case "chacha20-ietf", "xchacha20":
		return chacha20.NewUnauthenticatedCipher(spec.Key, iv)
	case "salsa20":
		return newSalsa20Stream(spec.Key, iv)
	default:
		return nil, fmt.Errorf("unsupported ss method %q", spec.Method)
	}
}

type salsa20Stream struct {
	key     [32]byte
	counter [16]byte
	block   [64]byte
	used    int
}

func newSalsa20Stream(key, iv []byte) (cipher.Stream, error) {
	if len(key) != 32 || len(iv) != 8 {
		return nil, fmt.Errorf("salsa20 requires 32-byte key and 8-byte IV")
	}
	s := &salsa20Stream{used: 64}
	copy(s.key[:], key)
	copy(s.counter[:8], iv)
	return s, nil
}

func (s *salsa20Stream) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("salsa20: output smaller than input")
	}
	for len(src) > 0 {
		if s.used == len(s.block) {
			var zero [64]byte
			salsa.XORKeyStream(s.block[:], zero[:], &s.counter, &s.key)
			s.incrementCounter()
			s.used = 0
		}
		n := len(s.block) - s.used
		if n > len(src) {
			n = len(src)
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ s.block[s.used+i]
		}
		s.used += n
		dst = dst[n:]
		src = src[n:]
	}
}

func (s *salsa20Stream) incrementCounter() {
	for i := 8; i < len(s.counter); i++ {
		s.counter[i]++
		if s.counter[i] != 0 {
			return
		}
	}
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

func evpBytesToKey(password string, keyLen int) []byte {
	var out []byte
	var prev []byte
	pass := []byte(password)
	for len(out) < keyLen {
		h := md5.New() //nolint:gosec
		h.Write(prev)  //nolint:errcheck
		h.Write(pass)  //nolint:errcheck
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}
