package transport

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"goproxy/utils"
)

func TestHTTPClientUsesSSJumper(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "callback-ok")
	}))
	defer origin.Close()

	proxy := startSSProxy(t, "aes-256-cfb", "secret")
	client := utils.NewHTTPClient(2*time.Second, "ss://aes-256-cfb:secret@"+proxy)
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "callback-ok" {
		t.Fatalf("body = %q, want callback-ok", body)
	}
}
