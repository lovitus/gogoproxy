package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"goproxy/ss"
	"goproxy/utils"

	"github.com/gobwas/ws"
)

// These public defaults are part of the v15.2 CLI wire contract.
const DefaultWSMethod = "aes-192-cfb"
const DefaultWSPassword = "snail007/goproxy"

type wsDialer struct {
	scheme  string
	dialer  Dialer
	tlsCfg  *tls.Config
	timeout time.Duration
	cipher  utils.WSCipherConfig
}

func newWSDialer(opts Options, base Dialer) (Dialer, error) {
	d := &wsDialer{
		scheme: opts.Type, timeout: transportTimeout(opts.Timeout), cipher: opts.WSCipher,
		dialer: base,
	}
	if d.scheme == "wss" {
		cfg, err := LoadTLSClientConfig(opts.CertFile, opts.KeyFile, opts.CertBytes, opts.KeyBytes, opts.TLSSingle, opts.CABytes)
		if err != nil {
			return nil, err
		}
		d.tlsCfg = cfg
	}
	return d, nil
}

func (d *wsDialer) Dial(ctx context.Context, addr string) (net.Conn, error) {
	u, err := url.Parse(wsDialURL(d.scheme, addr))
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != d.scheme || u.Fragment != "" {
		return nil, errors.New("invalid WebSocket endpoint")
	}
	address, err := utils.WebSocketUpstreamAddress(u)
	if err != nil {
		return nil, err
	}
	spec, err := webSocketCipher(d.cipher.WithQuery(u.Query()))
	if err != nil {
		return nil, err
	}
	// The release uses an HTTP Upgrade followed by a raw cipher stream.
	// A normal websocket message writer would add a second wire format.
	var raw net.Conn
	var handshake *io.LimitedReader
	dial := ws.Dialer{
		NetDial: func(ctx context.Context, _, target string) (net.Conn, error) {
			return d.dialer.Dial(ctx, target)
		},
		TLSConfig: d.tlsCfg,
		WrapConn: func(c net.Conn) net.Conn {
			raw = c
			handshake = &io.LimitedReader{R: c, N: 1 << 20}
			return &utils.ReaderConn{Conn: c, Reader: handshake}
		},
	}
	deadline, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	_, br, _, err := dial.Dial(deadline, wsDialURL(d.scheme, address))
	if err != nil {
		if handshake != nil && handshake.N == 0 {
			return nil, errors.New("WebSocket response headers exceed 1 MiB")
		}
		return nil, fmt.Errorf("ws dial %s: %w", u.Host, err)
	}
	// The upgrader may read the first encrypted bytes with the response.
	// Detach them before returning the pooled buffer to the library.
	if br != nil {
		prefix, _ := br.Peek(br.Buffered())
		raw = &utils.ReaderConn{Conn: raw, Reader: io.MultiReader(bytes.NewReader(bytes.Clone(prefix)), raw)}
		ws.PutReader(br)
	}
	return wrapTransportCipher(raw, *spec)
}

func wsDialURL(scheme, addr string) string {
	if strings.HasPrefix(addr, "ws://") || strings.HasPrefix(addr, "wss://") {
		return addr
	}
	host, query, found := strings.Cut(addr, "?")
	if !strings.Contains(host, "/") {
		host += "/"
	}
	if found {
		host += "?" + query
	}
	return scheme + "://" + host
}

func webSocketCipher(cfg utils.WSCipherConfig) (*ss.CipherSpec, error) {
	return proxyStreamCipher(cfg, "WebSocket")
}

type wsListener struct {
	tlsCfg *tls.Config
	cipher ss.CipherSpec
	timeout time.Duration
}

func newWSListener(opts Options) (Listener, error) {
	spec, err := webSocketCipher(opts.WSCipher)
	if err != nil {
		return nil, err
	}
	l := &wsListener{cipher: *spec, timeout: transportTimeout(opts.Timeout)}
	if opts.Type == "wss" {
		l.tlsCfg, err = proxyServerTLSConfig(opts)
		if err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *wsListener) Listen(_ context.Context, addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if l.tlsCfg != nil {
		ln = tls.NewListener(ln, l.tlsCfg)
	}
	n := &wsNetListener{
		Listener: ln, connections: make(chan net.Conn), closing: make(chan struct{}), done: make(chan struct{}),
	}
	upgrader := ws.HTTPUpgrader{Timeout: l.timeout}
	n.server = &http.Server{
		ReadHeaderTimeout: l.timeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					http.Error(w, "forbidden origin", http.StatusForbidden)
					return
				}
			}
			raw, rw, _, err := upgrader.Upgrade(r, w)
			if err != nil {
				if raw != nil {
					_ = raw.Close()
				}
				return
			}
			conn, err := wrapTransportCipher(&utils.ReaderConn{Conn: raw, Reader: rw.Reader}, l.cipher)
			if err != nil {
				return
			}
			select {
			case n.connections <- conn:
			case <-n.closing:
				_ = conn.Close()
			case <-n.done:
				_ = conn.Close()
			}
		}),
	}
	go func() {
		n.serveErr = n.server.Serve(ln)
		close(n.done)
	}()
	return n, nil
}

type wsNetListener struct {
	net.Listener
	server *http.Server
	connections chan net.Conn
	closing, done chan struct{}
	closeOnce sync.Once
	serveErr, closeErr error
}

func (l *wsNetListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connections:
		return conn, nil
	case <-l.closing:
		return nil, net.ErrClosed
	case <-l.done:
		return nil, l.serveErr
	}
}

func (l *wsNetListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.closing)
		_ = l.Listener.Close()
		l.closeErr = l.server.Close()
		<-l.done
	})
	return l.closeErr
}
