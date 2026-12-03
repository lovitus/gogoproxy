package geosite

import (
	"os"
	"path/filepath"
	"testing"
)

func TestListMatchRuleTypes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geosite.txt")
	data := "# comment\ndomain:example.com\nfull:exact.test\nkeyword:needle\nregexp:^api[0-9]+\\.test$\nregexp:[invalid\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{
		"example.com": true, "www.example.com:443": true, "badexample.com": false,
		"exact.test": true, "sub.exact.test": false, "has-needle.test": true,
		"api42.test": true, "api.test": false,
	}
	for host, want := range tests {
		if got := list.Match(host); got != want {
			t.Errorf("Match(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestNewMissingFile(t *testing.T) {
	if _, err := New(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected missing file error")
	}
}
