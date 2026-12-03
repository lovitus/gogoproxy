package utils

import (
	"bytes"
	"encoding/base64"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestExpandAddrSpecs(t *testing.T) {
	got, err := ExpandAddrSpecs([]string{":8081,:8082,:9000-9002", "127.0.0.1:7000-7001"})
	if err != nil {
		t.Fatalf("ExpandAddrSpecs returned error: %v", err)
	}
	want := []string{":8081", ":8082", ":9000", ":9001", ":9002", "127.0.0.1:7000", "127.0.0.1:7001"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestExpandAddrSpecsRejectsBadRange(t *testing.T) {
	if _, err := ExpandAddrSpecs([]string{":9002-9000"}); err == nil {
		t.Fatal("expected invalid range error")
	}
}

func TestDecodeBase64Value(t *testing.T) {
	encoded := "base64://" + base64.StdEncoding.EncodeToString([]byte("secret"))
	got, ok, err := DecodeBase64Value(encoded)
	if err != nil {
		t.Fatalf("DecodeBase64Value returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected base64 prefix to be detected")
	}
	if string(got) != "secret" {
		t.Fatalf("got %q", got)
	}
	if _, ok, err := DecodeBase64Value("plain"); err != nil || ok {
		t.Fatalf("plain value got ok=%v err=%v", ok, err)
	}
}

func TestCopyRateCountsBytes(t *testing.T) {
	src := bytes.NewBufferString("hello")
	var dst bytes.Buffer
	n, err := CopyRate(&dst, src, 0)
	if err != nil && err != io.EOF {
		t.Fatalf("CopyRate returned error: %v", err)
	}
	if n != 5 || dst.String() != "hello" {
		t.Fatalf("n=%d dst=%q", n, dst.String())
	}
}

func TestParseConfigArgsQuotesAndComments(t *testing.T) {
	got, err := ParseConfigArgs(strings.NewReader(`
# comment
http -p ":8080" --jumper "socks5://user:pa ss@127.0.0.1:1080" # tail
--only 'file name.txt'
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http", "-p", ":8080", "--jumper", "socks5://user:pa ss@127.0.0.1:1080", "--only", "file name.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}
