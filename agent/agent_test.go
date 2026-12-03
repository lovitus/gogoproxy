package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestAgentRegisterPollAndReport(t *testing.T) {
	for _, tc := range []struct{ name, id string }{{"explicit", "node-1"}, {"peer-address", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			reported := make(chan struct{})
			var registered atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ids := r.Header.Values("X-Proxy-Agent-ID")
				if r.Method != http.MethodPost || r.Header.Get("X-Proxy-Agent-Key") != "fixture" ||
					tc.id == "" && len(ids) != 0 || tc.id != "" && (len(ids) != 1 || ids[0] != tc.id) {
					t.Errorf("%s received unexpected method or identity headers", r.URL.Path)
				}
				switch r.URL.Path {
				case "/agent/register", "/agent/poll":
					var body struct{ ID *string `json:"id"` }
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == nil || *body.ID != tc.id {
						t.Errorf("%s received an unexpected node ID", r.URL.Path)
					}
					if r.URL.Path == "/agent/register" {
						registered.Store(true)
						w.WriteHeader(http.StatusNoContent)
					} else {
						if !registered.Load() {
							t.Error("poll before registration")
						}
						_ = json.NewEncoder(w).Encode([]action{{ID: "1", Type: "status"}})
					}
				case "/agent/report":
					var body actionResult
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.OK || body.ID != "1" || body.Status.ID != tc.id {
						t.Error("unexpected status report")
					}
					w.WriteHeader(http.StatusNoContent)
					close(reported)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			svc, err := New(Config{Key: "fixture", Cluster: server.URL, ID: tc.id, Interval: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- svc.Run(ctx) }()
			select {
			case <-reported:
				cancel()
			case err := <-done:
				t.Fatalf("agent exited before report: %v", err)
			case <-ctx.Done():
				t.Fatal("status report deadline")
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("agent did not stop after reporting")
			}
		})
	}
}

func TestAgentRedirectKeepsCredentialsAtConfiguredEndpoint(t *testing.T) {
	var foreignRequests atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer foreign.Close()
	for _, tc := range []struct {
		name   string
		status int
		local  bool
		accept bool
	}{
		{"another-port", http.StatusTemporaryRedirect, false, false},
		{"method-change", http.StatusFound, true, false},
		{"same-origin", http.StatusPermanentRedirect, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var delivered atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/prefix/agent/register":
					dest := foreign.URL
					if tc.local {
						dest = "/final"
					}
					http.Redirect(w, r, dest, tc.status)
				case "/final":
					if r.Method == http.MethodPost && r.Header.Get("X-Proxy-Agent-Key") == "fixture" {
						delivered.Store(true)
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			s, err := New(Config{Cluster: server.URL + "/prefix", Key: "fixture", ID: "node"})
			if err != nil {
				t.Fatal(err)
			}
			defer s.client.CloseIdleConnections()
			err = s.post(context.Background(), "/agent/register", s.snapshot(), nil)
			if (err == nil) != tc.accept || delivered.Load() != tc.accept || foreignRequests.Load() != 0 {
				t.Fatalf("registration err %v, same-origin delivery %v, other-origin requests %d", err, delivered.Load(), foreignRequests.Load())
			}
		})
	}
}

func TestAgentRemoteCredentialTransport(t *testing.T) {
	for _, tc := range []struct{
		endpoint, jumper string
		allowed bool
	}{
		{"example.test:55333", "", true},
		{"https://example.test/api", "", true},
		{"http://example.test", "", false},
		{"127.0.0.1:55333", "", true},
		{"http://127.0.0.1", "http://proxy.test", false},
		{"[::1]:55333", "", true},
	} {
		_, err := New(Config{Cluster: tc.endpoint, Jumper: tc.jumper, ID: "node", Key: "fixture"})
		if (err == nil) != tc.allowed {
			t.Errorf("endpoint %s with proxy %q, allowed %v, err %v", tc.endpoint, tc.jumper, tc.allowed, err)
		}
	}
}
