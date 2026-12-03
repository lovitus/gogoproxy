package utils

import (
	"bytes"
	"errors"
	"testing"
)

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > 2 {
		p = p[:2]
	}
	return w.Buffer.Write(p)
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestWriteFullHandlesShortWrites(t *testing.T) {
	w := &shortWriter{}
	if err := WriteFull(w, []byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	if w.String() != "abcdef" {
		t.Fatalf("output = %q", w.String())
	}
	if err := WriteFull(zeroWriter{}, []byte("x")); err == nil {
		t.Fatal("expected zero-write error")
	}
	if err := WriteFull(errorWriter{}, []byte("x")); !errors.Is(err, errTestWrite) {
		t.Fatalf("error = %v", err)
	}
}

var errTestWrite = errors.New("write failed")

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, errTestWrite }
