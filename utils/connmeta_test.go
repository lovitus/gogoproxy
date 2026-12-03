package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConnUpstreamMetadata(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if got := ConnUpstream(left); got != "" {
		t.Fatalf("untagged upstream = %q", got)
	}
	tagged := WithUpstream(left, "socks5://127.0.0.1:1080")
	if got := ConnUpstream(tagged); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("tagged upstream = %q", got)
	}
	if tagged.LocalAddr() != left.LocalAddr() || tagged.RemoteAddr() != left.RemoteAddr() {
		t.Fatal("metadata wrapper changed connection addresses")
	}
}

func TestTrafficReceiverGetsSelectedUpstreamIdentity(t *testing.T) {
	observed := make(chan string, 2)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			observed <- r.URL.Query().Get("upstream")
		case http.MethodPost:
			var batch []struct{ Upstream string }
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				t.Error(err)
			}
			if len(batch) == 1 {
				observed <- batch[0].Upstream
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	for _, tc := range []struct{ raw, want string }{
		{"proxy.example.test:8080", "proxy.example.test:8080"},
		{"[2001:db8::1]:1080", "[2001:db8::1]:1080"},
		{"http://report-user:report-pass@proxy.example.test:80?key=report-key#8", "http://proxy.example.test:80"},
		{"socks5://report-user:report-pass@[2001:db8::2]:1080", "socks5://[2001:db8::2]:1080"},
		{"ss://aes-256-cfb:report-pass@proxy.example.test:8388", "ss://proxy.example.test:8388"},
		{"trojan://:report-pass@proxy.example.test:443", "trojan://proxy.example.test:443"},
		{"httpwss://proxy.example.test:443/tunnel?parent-ws-password=report-pass&route=blue", "httpwss://proxy.example.test:443"},
		{"http://a:report-pass@proxy.example.test:80#1;http://b:report-pass@proxy.example.test:80#2", "http://proxy.example.test:80"},
		{"proxy.example.test:8080/ws?k=report-pass", "proxy.example.test:8080"},
		{"http://report-user:report-pass@proxy.example.test:bad?key=report-key", ""},
	} {
		selected := SelectUpstream(tc.raw)
		report := TrafficReport{URL: receiver.URL, Upstream: ConnUpstream(WithUpstream(left, selected)), Bytes: 1}
		ReportTraffic(context.Background(), report)
		counter := NewTrafficCounter(report, "fast", time.Hour, true)
		counter.Add(report.Bytes)
		counter.Finish(report.Bytes)
		FlushGlobalTraffic(report.URL, report.ProxyURL)
		for _, method := range []string{"GET", "POST"} {
			select {
			case got := <-observed:
				if got != tc.want {
					t.Fatalf("%s upstream differs from report identity %q", method, tc.want)
				}
			default:
				t.Fatalf("missing %s traffic report", method)
			}
		}
	}
}

func TestFailedTrafficReportLogsNoUpstreamCredentials(t *testing.T) {
	receiver := httptest.NewServer(http.NotFoundHandler())
	receiver.Close()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	const marker = "private-upstream-marker"
	conn := WithUpstream(left, "httpwss://"+marker+":"+marker+"@proxy.example.test:443/tunnel?key="+marker+"&parent-ws-password="+marker)
	var output bytes.Buffer
	sink := logger
	if sink == nil {
		sink = log.Default()
	}
	previous := sink.Writer()
	sink.SetOutput(&output)
	defer sink.SetOutput(previous)
	ReportTraffic(context.Background(), TrafficReport{URL: receiver.URL, Upstream: ConnUpstream(conn), Bytes: 1})
	if !strings.Contains(output.String(), "traffic report:") || strings.Contains(output.String(), marker) {
		t.Fatal("expected a delivery failure warning without upstream credentials")
	}
}
