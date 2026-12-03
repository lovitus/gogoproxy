package transport

import (
	"context"
	"crypto/sha1"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/crypto/pbkdf2"
)

type compressionMessage struct{ plain, framed string }

var compressionMessages = []compressionMessage{
	{"abcd", snappyID + snappyABCD},
	{strings.Repeat("A", 150), snappyID + snappyRepeatedA},
}

func (m compressionMessage) wire(compress bool) string {
	if compress {
		return m.framed
	}
	return m.plain
}

func writeCompressionMessage(t *testing.T, conn net.Conn, data string, deadline time.Time) {
	t.Helper()
	if err := conn.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if n, err := io.WriteString(conn, data); n != len(data) || err != nil {
		t.Fatalf("write %d bytes: %d, %v", len(data), n, err)
	}
}

func readCompressionMessage(t *testing.T, conn net.Conn, want string, deadline time.Time) {
	t.Helper()
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if n, err := io.ReadFull(conn, got); err != nil || string(got) != want {
		t.Fatalf("read %d of %d bytes: %v, got %x, want %x", n, len(want), err, got[:n], want)
	}
}

func TestTCPCompressionWithFramedPeer(t *testing.T) {
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	listener, err := NewListener(Options{Type: "tcp", Compress: true})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listener.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	guard := time.AfterFunc(time.Until(deadline), func() { _ = ln.Close() })
	defer guard.Stop()
	peer, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	writeCompressionMessage(t, peer, compressionMessages[0].framed, deadline)
	readCompressionMessage(t, c, compressionMessages[0].plain, deadline)
	writeCompressionMessage(t, c, compressionMessages[1].plain, deadline)
	readCompressionMessage(t, peer, compressionMessages[1].framed, deadline)
}

func TestKCPCompressionWithSmuxPeer(t *testing.T) {
	for _, tc := range []struct {
		name, method     string
		compress, noComp bool
	}{
		{"plain", "none", false, false},
		{"plain-nocomp", "none", false, true},
		{"snappy", "none", true, false},
		{"snappy-nocomp", "none", true, true},
		{"default-aes", "aes", true, false},
	} {
		cfg := DefaultKCPConfig("public-interop-fixture")
		cfg.Crypt, cfg.NoComp = tc.method, tc.noComp
		opts := Options{Type: "kcp", KCPConfig: &cfg, Compress: tc.compress}
		t.Run(tc.name+"/dial", func(t *testing.T) { checkKCPDialWire(t, opts) })
		t.Run(tc.name+"/listen", func(t *testing.T) { checkKCPListenWire(t, opts) })
	}
}

// Construct the peer with the released application's KDF and upstream
// libraries. It never uses the transport's key, compression or mux helpers.
func referenceKCPBlock(t *testing.T, cfg *KCPConfig) kcp.BlockCrypt {
	t.Helper()
	var block kcp.BlockCrypt
	var err error
	if cfg.Crypt == "none" {
		block, err = kcp.NewNoneBlockCrypt(nil)
	} else {
		key := []byte(cfg.Key)
		block, err = kcp.NewAESBlockCrypt(pbkdf2.Key(key, key, 4096, 32, sha1.New))
	}
	if err != nil {
		t.Fatal(err)
	}
	return block
}

func checkKCPDialWire(t *testing.T, opts Options) {
	t.Helper()
	pool := &KCPSessionPool{}
	opts.KCPSessions = pool
	defer pool.Close()
	cfg := opts.KCPConfig
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	ln, err := kcp.ListenWithOptions("127.0.0.1:0", referenceKCPBlock(t, cfg), cfg.DataShard, cfg.ParityShard)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ln.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(opts)
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	writeCompressionMessage(t, c, compressionMessages[0].plain, deadline)
	raw, err := ln.AcceptKCP()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetStreamMode(true)
	session, err := smux.Server(raw, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peer, err := session.AcceptStream()
	if err != nil {
		t.Fatalf("accept reference smux stream: %v", err)
	}
	defer peer.Close()
	readCompressionMessage(t, peer, compressionMessages[0].wire(opts.Compress), deadline)
	writeCompressionMessage(t, peer, compressionMessages[1].wire(opts.Compress), deadline)
	readCompressionMessage(t, c, compressionMessages[1].plain, deadline)

	second, err := d.Dial(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	canceled, abort := context.WithCancel(ctx)
	abort()
	if c, err := d.Dial(canceled, ln.Addr().String()); c != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled third stream: connection %v, error %v", c, err)
	}
	if second.LocalAddr().String() != c.LocalAddr().String() {
		t.Fatal("second stream opened another UDP socket")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	writeCompressionMessage(t, second, compressionMessages[0].plain, deadline)
	other, err := session.AcceptStream()
	if err != nil {
		t.Fatalf("second stream on the reference session: %v", err)
	}
	defer other.Close()
	readCompressionMessage(t, other, compressionMessages[0].wire(opts.Compress), deadline)
	writeCompressionMessage(t, other, compressionMessages[1].wire(opts.Compress), deadline)
	readCompressionMessage(t, second, compressionMessages[1].plain, deadline)
	pool.Close()
	if c, err := d.Dial(ctx, ln.Addr().String()); c != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("open stream after pool close: connection %v, error %v", c, err)
	}
}

func checkKCPListenWire(t *testing.T, opts Options) {
	t.Helper()
	cfg := opts.KCPConfig
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	listener, err := NewListener(opts)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listener.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	guard := time.AfterFunc(time.Until(deadline), func() { _ = ln.Close() })
	defer guard.Stop()
	raw, err := kcp.DialWithOptions(ln.Addr().String(), referenceKCPBlock(t, cfg), cfg.DataShard, cfg.ParityShard)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetStreamMode(true)
	session, err := smux.Client(raw, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for i, request := range compressionMessages {
		reply := compressionMessages[1-i]
		peer, err := session.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		writeCompressionMessage(t, peer, request.wire(opts.Compress), deadline)
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		readCompressionMessage(t, c, request.plain, deadline)
		writeCompressionMessage(t, c, reply.plain, deadline)
		readCompressionMessage(t, peer, reply.wire(opts.Compress), deadline)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := peer.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after close: %v", err)
	}
}
