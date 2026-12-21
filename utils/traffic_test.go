package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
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

func TestTrafficCounterFastGlobalRetainsFailedBatchForRetry(t *testing.T) {
	var calls atomic.Int32
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		if call == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var body []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if len(body) != 1 || body[0]["bytes"].(float64) != 11 {
			t.Errorf("retry batch = %#v, want one bytes=11 report", body)
		}
		got <- "delivered"
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "fast", time.Hour, true)
	c.Add(11)
	c.Finish(0)
	FlushGlobalTraffic(srv.URL, "")
	FlushGlobalTraffic(srv.URL, "")

	select {
	case <-got:
	case <-time.After(time.Second):
		t.Fatalf("failed traffic batch was not retried, callback calls=%d", calls.Load())
	}
}

func TestTrafficCounterFastGlobalRequeuePreservesReportsFinishedDuringPost(t *testing.T) {
	var calls atomic.Int32
	var total atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	second := make(chan struct{})
	var secondOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		var body []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if call == 1 {
			close(started)
			<-release
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for _, row := range body {
			total.Add(int64(row["bytes"].(float64)))
		}
		secondOnce.Do(func() { close(second) })
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	for i := 1; i <= maxGlobalTrafficBatch+1; i++ {
		c := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "fast", time.Hour, true)
		c.Add(int64(i))
		c.Finish(0)
	}
	done := make(chan struct{})
	go func() {
		FlushGlobalTraffic(srv.URL, "")
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first batch was not posted")
	}
	extra := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "fast", time.Hour, true)
	extra.Add(maxGlobalTrafficBatch + 2)
	extra.Finish(0)
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("initial flush did not finish")
	}
	FlushGlobalTraffic(srv.URL, "")
	select {
	case <-second:
	case <-time.After(time.Second):
		t.Fatal("requeued batch was not posted")
	}
	want := int64((maxGlobalTrafficBatch+1)*(maxGlobalTrafficBatch+2)/2 + maxGlobalTrafficBatch + 2)
	if got := total.Load(); got != want {
		t.Fatalf("reported bytes = %d, want %d across retry", got, want)
	}
}

func TestTrafficCounterFastGlobalBoundsFailedRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	c := NewTrafficCounter(TrafficReport{URL: srv.URL, Service: "http"}, "fast", time.Hour, true)
	c.Add(13)
	c.Finish(0)
	for range maxReportAttempts + 2 {
		FlushGlobalTraffic(srv.URL, "")
	}
	if got := calls.Load(); got != maxReportAttempts {
		t.Fatalf("failed callback calls = %d, want bounded at %d", got, maxReportAttempts)
	}
}
