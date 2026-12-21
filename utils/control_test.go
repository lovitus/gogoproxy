package utils

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestControlManagerReportsAndClosesByConnID(t *testing.T) {
	observed := make(chan ControlConn, 1)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		var conns []ControlConn
		if err := json.Unmarshal([]byte(r.Form.Get("conns")), &conns); err != nil {
			t.Error(err)
			return
		}
		if len(conns) != 1 {
			t.Errorf("conns len = %d, want 1", len(conns))
			return
		}
		if r.Form.Get("user") != "u" || r.Form.Get("ip") != "pipe" {
			t.Error("control form did not carry the registered username and source")
		}
		select {
		case observed <- conns[0]:
		default:
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"conns": []string{conns[0].ID}})
	}))
	defer control.Close()

	manager := NewControlManager(control.URL, 10*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); manager.Wait() }()
	manager.Start(ctx)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_, unregister := manager.Register(server, "u")
	defer unregister()

	closed := make(chan struct{})
	go func() {
		_, _ = client.Read(make([]byte, 1))
		close(closed)
	}()

	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("expected control manager to close matching connection")
	}
	select {
	case c := <-observed:
		if c.ID == "" || c.User != "u" || c.Client != "pipe" || c.Server != "pipe" {
			t.Fatalf("unexpected registered connection: %+v", c)
		}
	default:
		t.Fatal("connection closed before the control callback")
	}
}

func TestControlManagerGzipPost(t *testing.T) {
	gotEncoding := make(chan string, 1)
	gotForm := make(chan string, 1)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding <- r.Header.Get("Content-Encoding")
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		defer zr.Close()
		body, err := io.ReadAll(zr)
		if err != nil {
			t.Error(err)
			return
		}
		gotForm <- string(body)
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}))
	defer control.Close()

	manager := NewControlManagerProxyGzip(control.URL, 10*time.Millisecond, "", true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.Start(ctx)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_, unregister := manager.Register(server, "u")
	defer unregister()

	select {
	case enc := <-gotEncoding:
		if enc != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", enc)
		}
	case <-time.After(time.Second):
		t.Fatal("control request not received")
	}
	select {
	case form := <-gotForm:
		if !strings.Contains(form, "user=u") {
			t.Fatalf("expected user in form, got %q", form)
		}
	case <-time.After(time.Second):
		t.Fatal("control form not received")
	}
}

func TestControlManagerSnapshot(t *testing.T) {
	manager := NewControlManager("http://127.0.0.1", time.Second)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_, unregister := manager.Register(server, "user")
	defer unregister()
	snap := manager.Snapshot()
	if len(snap) != 1 || snap[0].User != "user" || snap[0].Client == "" || snap[0].Server == "" {
		t.Fatalf("bad snapshot: %+v", snap)
	}
	go io.Copy(io.Discard, client) //nolint:errcheck
}

func TestControlManagerInvalidatesAuthCacheOnClose(t *testing.T) {
	for _, tc := range []struct {
		name, login, users, ips, wantUser, wantIP string
		byID, blankID                             bool
	}{
		{name: "named ID takes precedence", login: "alice", users: "other", ips: "pipe", wantUser: "alice", byID: true},
		{name: "anonymous ID revokes the source", users: "other", wantIP: "pipe", byID: true},
		{name: "username", login: "alice", users: "alice", wantUser: "alice"},
		{name: "source IP", login: "alice", ips: "pipe", wantIP: "pipe"},
		{name: "invalid ID matches nothing", login: "alice", users: "alice", ips: "pipe", blankID: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var posted []ControlConn
				if err := json.Unmarshal([]byte(r.FormValue("conns")), &posted); err != nil || len(posted) != 1 {
					t.Error("expected one connection in the control report")
					return
				}
				var ids []string
				if tc.byID {
					ids = []string{posted[0].ID}
				} else if tc.blankID {
					ids = []string{" "}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"user": tc.users, "ip": tc.ips, "conns": ids})
			}))
			defer control.Close()
			m := NewControlManager(control.URL, time.Hour)
			server, client := net.Pipe()
			t.Cleanup(func() { server.Close(); client.Close() })
			_ = server.SetDeadline(time.Now().Add(3 * time.Second))
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			_, unregister := m.Register(server, tc.login)
			defer unregister()
			// The peer must still be connected while its cached approval is being revoked.
			peerResult := make(chan string, 1)
			go func() {
				data, err := io.ReadAll(client)
				if err != nil {
					peerResult <- "read error"
					return
				}
				peerResult <- string(data)
			}()
			m.SetInvalidator(func(user, ip string) {
				if tc.blankID || user != tc.wantUser || ip != tc.wantIP {
					t.Errorf("invalidated (%q, %q), want (%q, %q)", user, ip, tc.wantUser, tc.wantIP)
				}
				if _, err := io.WriteString(server, "revoked"); err != nil {
					t.Errorf("connection already closed during cache invalidation: %v", err)
				}
			})
			m.check(t.Context())
			want := "revoked"
			if tc.blankID {
				want = "still open"
				if _, err := io.WriteString(server, want); err != nil {
					t.Errorf("unmatched connection was closed: %v", err)
				}
				server.Close()
			}
			if got := <-peerResult; got != want {
				t.Fatalf("peer received %q before EOF, want %q", got, want)
			}
		})
	}
}

func TestControlRevokesReportedIDAfterClientDisconnects(t *testing.T) {
	reports := make(chan []ControlConn, 1)
	replies := make(chan []string, 1)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var posted []ControlConn
		if err := json.Unmarshal([]byte(r.FormValue("conns")), &posted); err != nil {
			t.Error(err)
			return
		}
		reports <- posted
		select {
		case ids := <-replies:
			_ = json.NewEncoder(w).Encode(map[string]any{"user": "new", "conns": ids})
		case <-r.Context().Done():
		}
	}))
	defer control.Close()
	m := NewControlManager(control.URL, time.Hour)
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	oldID, retire := m.Register(server, "old")
	var cleared [][2]string
	m.SetInvalidator(func(user, ip string) { cleared = append(cleared, [2]string{user, ip}) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.check(ctx)
	}()
	select {
	case posted := <-reports:
		if len(posted) != 1 || posted[0].ID != oldID {
			t.Fatal("controller did not receive the original connection")
		}
	case <-done:
		t.Fatal("control request ended before the controller received the connection")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	retire()
	client.Close()
	fresh, peer := net.Pipe()
	defer fresh.Close()
	defer peer.Close()
	newID, unregister := m.Register(fresh, "new")
	defer unregister()
	replies <- []string{oldID, newID}
	<-done
	if len(cleared) != 1 || cleared[0] != [2]string{"old", ""} {
		t.Fatalf("cache revocations = %v, want only the reported user", cleared)
	}
	if err := fresh.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("unreported connection closed: %v", err)
	}
}

func TestControlUserRevocationClosesConnectionAddedAfterSnapshot(t *testing.T) {
	posted := make(chan struct{})
	release := make(chan struct{})
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		close(posted)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"user": "alice"})
	}))
	defer control.Close()

	m := NewControlManager(control.URL, time.Hour)
	oldPeer, oldConn := net.Pipe()
	defer oldPeer.Close()
	defer oldConn.Close()
	_, unregisterOld := m.Register(oldConn, "alice")
	defer unregisterOld()

	checkDone := make(chan struct{})
	go func() {
		m.check(t.Context())
		close(checkDone)
	}()
	select {
	case <-posted:
	case <-time.After(time.Second):
		t.Fatal("control request was not posted")
	}

	newPeer, newConn := net.Pipe()
	defer newPeer.Close()
	defer newConn.Close()
	_, unregisterNew := m.Register(newConn, "alice")
	defer unregisterNew()
	close(release)

	select {
	case <-checkDone:
	case <-time.After(time.Second):
		t.Fatal("control check did not finish")
	}

	readClosed := func(conn net.Conn) bool {
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		var b [1]byte
		_, err := conn.Read(b[:])
		var timeout net.Error
		return errors.Is(err, net.ErrClosed) || err == io.EOF || !errors.As(err, &timeout) || !timeout.Timeout()
	}
	if !readClosed(oldPeer) {
		t.Fatal("connection present in the snapshot was not closed")
	}
	if !readClosed(newPeer) {
		t.Fatal("revoked user retained a connection opened while the decision was pending")
	}
}
