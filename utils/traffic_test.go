package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTrafficCounterNormalReportsTotal(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.URL.Query().Get("bytes")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "normal", 0, false)
	c.Add(5)
	c.Finish(12)

	select {
	case v := <-got:
		if v != "12" {
			t.Fatalf("bytes = %q, want 12", v)
		}
	case <-time.After(time.Second):
		t.Fatal("traffic report not received")
	}
}

func TestValidateTrafficMode(t *testing.T) {
	for _, mode := range []string{"", "normal", "fast", "FAST"} {
		if err := ValidateTrafficMode(mode); err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
	if err := ValidateTrafficMode("typo"); err == nil {
		t.Fatal("invalid traffic mode was accepted")
	}
}

func TestTrafficCounterFastFlushesDelta(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.URL.Query().Get("bytes")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "fast", time.Hour, false)
	c.Add(7)
	c.Finish(0)

	select {
	case v := <-got:
		if v != "7" {
			t.Fatalf("bytes = %q, want 7", v)
		}
	case <-time.After(time.Second):
		t.Fatal("traffic report not received")
	}
}

func TestTrafficCounterFastGlobalPostsBatch(t *testing.T) {
	got := make(chan []map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		var body []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		got <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "fast", 10*time.Millisecond, true)
	c.Add(9)
	c.Finish(0)

	select {
	case body := <-got:
		if len(body) != 1 || body[0]["bytes"].(float64) != 9 {
			t.Fatalf("batch = %#v, want one bytes=9 report", body)
		}
	case <-time.After(time.Second):
		t.Fatal("traffic batch not received")
	}
}
