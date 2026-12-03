package transport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/golang/snappy"
)

// First two flushed chunks of golang/snappy v0.0.1 TestWriterGoldenOutput.
const (
	snappyID        = "\xff\x06\x00\x00sNaPpY"
	snappyABCD      = "\x01\x08\x00\x00\x68\x10\xe6\xb6abcd"
	snappyRepeatedA = "\x00\x11\x00\x00\x5f\xeb\xf2\x10\x96\x01\x00A\xfe\x01\x00\xfe\x01\x00\x52\x01\x00"
)

type compressionTestConn struct {
	net.Conn
	input  io.Reader
	output io.Writer
}

func (c compressionTestConn) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c compressionTestConn) Write(p []byte) (int, error) { return c.output.Write(p) }

type compressionTestWrite func([]byte) (int, error)

func (f compressionTestWrite) Write(p []byte) (int, error) { return f(p) }

func TestCompressConnHandlesShortUnderlyingWrites(t *testing.T) {
	var wire bytes.Buffer
	short := compressionTestWrite(func(p []byte) (int, error) {
		return wire.Write(p[:min(3, len(p))])
	})
	c := newCompressConn(compressionTestConn{output: short})
	for _, step := range []struct{ data, want string }{
		{"", ""},
		{"abcd", snappyID + snappyABCD},
		{strings.Repeat("A", 150), snappyID + snappyABCD + snappyRepeatedA},
	} {
		n, err := c.Write([]byte(step.data))
		if n != len(step.data) || err != nil || wire.String() != step.want {
			t.Fatalf("write %d bytes: n=%d err=%v wire=%x", len(step.data), n, err, wire.Bytes())
		}
	}
}

func TestCompressConnReadsV001Stream(t *testing.T) {
	input := iotest.OneByteReader(strings.NewReader(snappyID + snappyABCD + snappyRepeatedA))
	got, err := io.ReadAll(newCompressConn(compressionTestConn{input: input}))
	if err != nil || string(got) != "abcd"+strings.Repeat("A", 150) {
		t.Fatalf("read reference stream: %q, %v", got, err)
	}
}

func TestCompressConnResumesInitialProbe(t *testing.T) {
	const wire = snappyID + snappyABCD
	for _, split := range []int{0, 2, 7} {
		t.Run(strconv.Itoa(split), func(t *testing.T) {
			raw, peer := net.Pipe()
			defer raw.Close()
			defer peer.Close()
			end := time.Now().Add(5 * time.Second)
			if err := raw.SetDeadline(end); err != nil {
				t.Fatal(err)
			}
			if err := peer.SetDeadline(end); err != nil {
				t.Fatal(err)
			}
			probe := make(chan error, 1)
			go func() {
				var err error
				if split > 0 {
					_, err = io.WriteString(peer, wire[:split])
				}
				if err == nil {
					err = raw.SetReadDeadline(time.Now().Add(-time.Second))
				}
				probe <- err
			}()
			c := newCompressConn(raw)
			var data [4]byte
			if n, err := c.Read(data[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("probe: %d, %v", n, err)
			}
			if err := <-probe; err != nil {
				t.Fatal(err)
			}
			if err := c.SetReadDeadline(end); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := io.WriteString(peer, wire[split:])
				done <- err
			}()
			if _, err := io.ReadFull(c, data[:]); err != nil || string(data[:]) != "abcd" {
				t.Fatalf("after probe: %q, %v", data, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCompressConnRejectsInvalidFraming(t *testing.T) {
	for _, tc := range []struct {
		name, wire string
		want       error
	}{
		{"oversized-header-only", snappyID + "\x00\xff\xff\xff", snappy.ErrUnsupported},
		{"wrong-checksum", snappyID + "\x01\x08\x00\x00\x69\x10\xe6\xb6abcd", snappy.ErrCorrupt},
		{"truncated-data", snappyID + snappyABCD[:9], snappy.ErrCorrupt},
		{"missing-identifier", snappyABCD, snappy.ErrCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The oversized declaration must be rejected before requesting any payload.
			src := io.Reader(strings.NewReader(tc.wire))
			if tc.name == "oversized-header-only" {
				src = io.MultiReader(src, iotest.ErrReader(errors.New("read beyond header")))
			}
			c := newCompressConn(compressionTestConn{input: src})
			if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, tc.want) {
				t.Fatalf("n=%d err=%v, want %v", n, err, tc.want)
			}
		})
	}
}

func TestCompressConnMultiChunkAndWriteFailure(t *testing.T) {
	const block = 64 << 10
	data := bytes.Repeat([]byte("abcdefgh"), block/4+3)
	var wire bytes.Buffer
	c := newCompressConn(compressionTestConn{output: &wire})
	if n, err := c.Write(data); n != len(data) || err != nil {
		t.Fatalf("write %d bytes: %d, %v", len(data), n, err)
	}
	got, err := io.ReadAll(snappy.NewReader(bytes.NewReader(wire.Bytes())))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("upstream decoded %d bytes: %v", len(got), err)
	}

	var first bytes.Buffer
	w := snappy.NewBufferedWriter(&first)
	if _, err := w.Write(data[:block]); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("wire write interrupted")
	budget := first.Len() + 2
	broken := compressionTestWrite(func(p []byte) (int, error) {
		if len(p) > budget {
			n := budget
			budget = 0
			return n, fault
		}
		budget -= len(p)
		return len(p), nil
	})
	c = newCompressConn(compressionTestConn{output: broken})
	if n, err := c.Write(data); n != block || !errors.Is(err, fault) {
		t.Fatalf("after one complete chunk: %d, %v", n, err)
	}
	if n, err := c.Write([]byte("retry")); n != 0 || !errors.Is(err, fault) {
		t.Fatalf("after incomplete wire chunk: %d, %v", n, err)
	}
	stalled := compressionTestWrite(func([]byte) (int, error) { return 0, nil })
	c = newCompressConn(compressionTestConn{output: stalled})
	if n, err := c.Write([]byte("x")); n != 0 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("zero-progress write: %d, %v", n, err)
	}
}
