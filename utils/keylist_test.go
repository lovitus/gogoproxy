package utils

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParseKeySetSources(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(file, []byte("file_a\nfile_b # comment\nfile_c,file_d\n"), 0600); err != nil {
		t.Fatal(err)
	}
	encoded := "base64://" + base64.StdEncoding.EncodeToString([]byte("b64_a\nb64_b,b64_c\n# ignored\n"))
	got, err := ParseKeySet([]string{"str://str_a,str_b", encoded, file, "literal_a,literal_b", "single"})
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	for _, key := range []string{
		"str_a", "str_b",
		"b64_a", "b64_b", "b64_c",
		"file_a", "file_b", "file_c", "file_d",
		"literal_a", "literal_b", "single",
	} {
		if _, ok := got[key]; !ok {
			t.Fatalf("missing key %q in %#v", key, got)
		}
	}
}

func TestParseKeySetMissingFileAndEmptyPolicy(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	for _, path := range []string{missing, "file://" + missing} {
		if _, err := ParseKeySet([]string{path}); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing policy file: got %v", err)
		}
	}
	for _, source := range []string{"", "  ", "str://", "base64://IyBubyBrZXlzCg=="} {
		got, err := ParseKeySet([]string{source})
		if err != nil || got == nil || len(got) != 0 {
			t.Errorf("explicit empty policy: %v, %v", got, err)
		}
	}
	if got, err := ParseKeySet(nil); err != nil || got != nil {
		t.Errorf("omitted policy: %v, %v", got, err)
	}
}
