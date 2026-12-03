package transport

import (
	"context"
	"crypto/aes"
	"crypto/sha256"
	"fmt"
	"net"
	"strings"

	"goproxy/ss"
	"goproxy/utils"

	"golang.org/x/crypto/pbkdf2"
)

// ValidStreamCipherMethod reports whether WS and TCPS support the named v15.2 cipher.
func ValidStreamCipherMethod(method string) bool {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"des-cfb", "bf-cfb", "cast5-cfb", "rc4-md5", "rc4-md5-6", "chacha20", "chacha20-ietf":
		return true
	}
	return false
}

func proxyStreamCipher(cfg utils.StreamCipherConfig, transport string) (*ss.CipherSpec, error) {
	method := strings.TrimSpace(cfg.Method)
	if method == "" {
		method = DefaultWSMethod
	}
	if !ValidStreamCipherMethod(method) {
		return nil, fmt.Errorf("unsupported %s cipher method", transport)
	}
	password := cfg.Password
	if password == "" {
		password = DefaultWSPassword
	}
	spec, err := ss.NewCipherSpec(method, password)
	return &spec, err
}

// Public wire constant from GoProxy conncrypt. Both boundary newlines are
// part of the salt. Changing it makes -z/-Z incompatible with v15.2.
const conncryptSalt = `
(;QUHj.BQ?RXzYSO]ifkXp/G!kFmWyXyEV6Nt!d|@bo+N$L9+<d$|g6e26T}
Ao<:>SOd,6acYKY_ec+(x"R";\'4&fTAVu92GVA-wxBptOTM^2,iP5%)wnhW
hwk=]Snsgymt!3gbP2pe=J//}1a?lp9ej=&TB!C_V(cT2?z8wyoL_-13fd[]
`

func conncryptSpec(password string) ss.CipherSpec {
	return ss.CipherSpec{
		Method: "aes-256-cfb", IVLen: aes.BlockSize,
		Key: pbkdf2.Key([]byte(password), []byte(conncryptSalt), 2048, 32, sha256.New),
	}
}

type encryptDialer struct {
	inner Dialer
	spec  ss.CipherSpec
}

func (d *encryptDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := d.inner.Dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	return wrapTransportCipher(conn, d.spec)
}

type encryptListener struct {
	inner Listener
	spec  ss.CipherSpec
}

func (l *encryptListener) Listen(ctx context.Context, addr string) (net.Listener, error) {
	ln, err := l.inner.Listen(ctx, addr)
	if err != nil {
		return nil, err
	}
	return &encryptNetListener{Listener: ln, spec: l.spec}, nil
}

type encryptNetListener struct {
	net.Listener
	spec ss.CipherSpec
}

func (l *encryptNetListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return wrapTransportCipher(conn, l.spec)
}

func wrapTransportCipher(conn net.Conn, spec ss.CipherSpec) (net.Conn, error) {
	wrapped, err := ss.WrapGoProxyStream(conn, spec)
	if err != nil {
		_ = conn.Close()
	}
	return wrapped, err
}
