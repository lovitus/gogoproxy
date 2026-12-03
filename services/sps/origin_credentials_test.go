package sps

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSPSOriginCredentialIsolation(t *testing.T) {
	for _, tc := range []struct{ name, trailer string }{
		{"declared proxy trailer", "X-Receipt, Proxy-Authorization"},
		{"undeclared proxy trailer", "X-Receipt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = origin.Close() })
			done := make(chan error, 1)
			go func() { done <- inspectOriginRequest(origin) }()

			// An otherwise eligible configured parent exists. Geo routing takes
			// its direct branch for this nonmatching target.
			_, addr := startSPSTestService(t, Config{
				ParentAddrs: []string{"http://" + origin.Addr().String()},
				GeoCountry:  "ZZ", LBRetryTime: time.Hour,
			})
			c := cascadeDial(t, addr)
			host := origin.Addr().String()
			request := "POST http://%s/first HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic dTpw\r\nAuthorization: Bearer origin\r\n" +
				"Transfer-Encoding: chunked\r\nTrailer: %s\r\n\r\n4\r\ndata\r\n0\r\nX-Receipt: kept\r\nProxy-Authorization: Basic dDp0\r\n\r\n" +
				"GET http://%s/second HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic czpz\r\n\r\n"
			if _, err := fmt.Fprintf(c, request, host, host, tc.trailer, host, host); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func inspectOriginRequest(ln net.Listener) error {
	c, err := ln.Accept()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return err
	}
	defer req.Body.Close()
	_, declared := req.Trailer["Proxy-Authorization"]
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return err
	}
	// Return a final response before waiting for EOF on the upstream socket.
	if _, err := io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	if declared || len(req.Trailer.Values("Proxy-Authorization")) != 0 || len(req.Header.Values("Proxy-Authorization")) != 0 {
		return fmt.Errorf("origin received a proxy credential field or trailer declaration")
	}
	if req.Method != "POST" || req.RequestURI != "/first" || string(body) != "data" ||
		req.Trailer.Get("X-Receipt") != "kept" || req.Header.Get("Authorization") != "Bearer origin" {
		return fmt.Errorf("origin lost method, path, content, trailer, or origin credentials")
	}
	remainder, err := io.ReadAll(br)
	if err != nil {
		return err
	}
	if len(remainder) != 0 {
		return fmt.Errorf("origin received %d bytes after its request", len(remainder))
	}
	return nil
}

func TestSPSRefusesFramedCONNECTBeforeDial(t *testing.T) {
	var connections atomic.Int32
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	peer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	peer.Start()
	t.Cleanup(peer.Close)
	_, address := startSPSTestService(t, Config{ParentAddrs: []string{peer.URL}, LBRetryTime: time.Hour})
	target := peer.Listener.Addr().String()
	for _, framing := range []string{"Content-Length: 1\r\n\r\nx", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"} {
		conn := cascadeDial(t, address)
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s", target, target, framing); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || connections.Load() != 0 {
			t.Fatalf("framed CONNECT returned %d, peer accepted %d connections", resp.StatusCode, connections.Load())
		}
	}
}
