package geoip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewRejectsMissingAndInvalidDatabase(t *testing.T) {
	if _, err := New(filepath.Join(t.TempDir(), "missing.mmdb")); err == nil {
		t.Fatal("expected missing database error")
	}
	path := filepath.Join(t.TempDir(), "invalid.mmdb")
	if err := os.WriteFile(path, []byte("not an mmdb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(path); err == nil {
		t.Fatal("expected invalid database error")
	}
}
