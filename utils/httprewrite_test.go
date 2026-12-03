package utils

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	rewriteTestHost = "backend.example:8080"
	rewriteTestIP   = "2001:db8::8"
)

type rewriteTestPeer struct{ net.Conn }

func (rewriteTestPeer) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(rewriteTestIP), Port: 44000}
}

func writeRewriteBytes(dst net.Conn, data string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(dst, data)
		done <- err
	}()
	return done
}

// peer is the public TCP client; relay is the connection consumed by CopyConn.
// All assertions below use the existing exported entry point.
func openRewritePair(t *testing.T, first string) (peer, relay net.Conn) {
	t.Helper()
	server, peer := net.Pipe()
	t.Cleanup(func() {
		peer.Close()
		server.Close()
	})
	until := time.Now().Add(4 * time.Second)
	if err := peer.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	var wrote <-chan error
	if first != "" {
		wrote = writeRewriteBytes(peer, first)
	}
	relay = RewriteHTTPHostConn(rewriteTestPeer{server}, rewriteTestHost)
	t.Cleanup(func() {
		relay.Close()
		if wrote != nil {
			if err := <-wrote; err != nil && !t.Failed() {
				t.Errorf("initial client write: %v", err)
			}
		}
	})
	if err := relay.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	return peer, relay
}

func expectRewriteBytes(t *testing.T, src io.Reader, want string) {
	t.Helper()
	b := make([]byte, len(want))
	if _, err := io.ReadFull(src, b); err != nil {
		t.Fatalf("read %d wire bytes: %v", len(want), err)
	}
	if string(b) != want {
		t.Fatalf("different wire data (first up to 80 bytes): got %q, want %q", b[:min(len(b), 80)], want[:min(len(want), 80)])
	}
}

func expectRewrittenHead(t *testing.T, r *bufio.Reader, firstLine string) textproto.MIMEHeader {
	t.Helper()
	expectRewriteBytes(t, r, firstLine+"\r\n")
	h, err := textproto.NewReader(r).ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]string{"Host": rewriteTestHost, "X-Real-IP": rewriteTestIP, "X-Forwarded-For": rewriteTestIP} {
		if got := h.Values(field); len(got) != 1 || got[0] != want {
			t.Fatalf("%s = %q, want exactly [%q]", field, got, want)
		}
	}
	return h
}

func deliverRewriteResponse(t *testing.T, relay, peer net.Conn, data string) {
	t.Helper()
	wrote := writeRewriteBytes(relay, data)
	expectRewriteBytes(t, peer, data)
	if err := <-wrote; err != nil {
		t.Fatalf("relay response: %v", err)
	}
}

func TestHTTPHostSequentialAndPipelinedRequests(t *testing.T) {
	const first = "GET /first HTTP/1.1\r\nHost: public.example\r\nX-Real-IP: supplied\r\nx-real-ip: other\r\nX-Forwarded-For: supplied, other\r\n\r\n"
	const next = "GET http://public.example:2500/b%2Fc?q=a%2Fb HTTP/1.1\r\nHost: public.example\r\n\r\n"
	const last = "GET /last HTTP/1.1\r\nHost: public.example\r\n\r\n"
	const ok = "HTTP/1.1 204 No Content\r\n\r\n"
	peer, relay := openRewritePair(t, first)
	r := bufio.NewReader(relay)
	expectRewrittenHead(t, r, "GET /first HTTP/1.1")
	deliverRewriteResponse(t, relay, peer, ok)
	wrote := writeRewriteBytes(peer, next+last)
	expectRewrittenHead(t, r, "GET http://"+rewriteTestHost+"/b%2Fc?q=a%2Fb HTTP/1.1")
	expectRewrittenHead(t, r, "GET /last HTTP/1.1")
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	deliverRewriteResponse(t, relay, peer, ok+ok)
}

func TestHTTPHostBodyWireAndFollowingRequest(t *testing.T) {
	const next = "GET /next HTTP/1.1\r\nHost: public.example\r\n\r\n"
	body := strings.Repeat("body\r\n\r\n", 9<<10) + next
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%t", chunked), func(t *testing.T) {
			wire := body
			fields := fmt.Sprintf("Content-Length: %d\r\n", len(body))
			if chunked {
				fields = "Transfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n"
				wire = fmt.Sprintf("%x;part=first\r\n%s\r\n0;done=yes\r\nx-checksum: Good\r\n\r\n", len(body), body)
			}
			peer, relay := openRewritePair(t, "POST /upload HTTP/1.1\r\nHost: old\r\n"+fields+"\r\n"+wire[:3])
			r := bufio.NewReader(relay)
			expectRewrittenHead(t, r, "POST /upload HTTP/1.1")
			wrote := writeRewriteBytes(peer, wire[3:]+next)
			expectRewriteBytes(t, r, wire)
			expectRewrittenHead(t, r, "GET /next HTTP/1.1")
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTPHostExpectContinueAndEarlyFinal(t *testing.T) {
	const post = "POST /upload HTTP/1.1\r\nHost: old\r\nExpect: 100-continue\r\n"
	const interim = "HTTP/1.1 103 Early Hints\r\n\r\n"
	const next = "GET /after HTTP/1.1\r\nHost: old\r\n\r\n"
	for _, tc := range []struct{ name, framing, body, final string }{
		{"length", "Content-Length: 4\r\n", "DATA", ""},
		{"chunked", "Transfer-Encoding: chunked\r\nTrailer: X-Done\r\n", "4;ok=yes\r\nDATA\r\n0\r\nX-Done: yes\r\n\r\n", ""},
		{"early-final", "Content-Length: 4\r\n", "", "417 Expectation Failed"},
		{"response-close", "Content-Length: 4\r\n", "", "200 OK\r\nConnection: close"},
		{"request-close", "Content-Length: 4\r\nConnection: close\r\n", "", "200 OK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, relay := openRewritePair(t, post+tc.framing+"\r\n")
			r := bufio.NewReader(relay)
			h := expectRewrittenHead(t, r, "POST /upload HTTP/1.1")
			if h.Get("Expect") != "100-continue" {
				t.Fatalf("Expect = %q", h.Get("Expect"))
			}
			deliverRewriteResponse(t, relay, peer, interim)
			if tc.body != "" {
				deliverRewriteResponse(t, relay, peer, "HTTP/1.1 100 Continue\r\n\r\n")
				wrote := writeRewriteBytes(peer, tc.body+next)
				expectRewriteBytes(t, r, tc.body)
				expectRewrittenHead(t, r, "GET /after HTTP/1.1")
				if err := <-wrote; err != nil {
					t.Fatal(err)
				}
				deliverRewriteResponse(t, relay, peer, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
				return
			}
			// A relay is already waiting for the upload. The backend sends
			// its final body separately; the client never sends the upload.
			stopped := make(chan error, 1)
			go func() {
				_, err := r.ReadByte()
				stopped <- err
			}()
			deliverRewriteResponse(t, relay, peer, "HTTP/1.1 "+tc.final+"\r\nContent-Length: 6\r\n\r\n")
			deliverRewriteResponse(t, relay, peer, "denied")
			if err := <-stopped; err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("pending upload read ended with %v", err)
			}
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("client read after complete early response = %v", err)
			}
		})
	}
}

func TestHTTPHostEarlySuccessDuringUpload(t *testing.T) {
	const next = "GET /again HTTP/1.1\r\nHost: public.example\r\n\r\n"
	for _, tc := range []struct{ name, fields, first, last string }{
		{"length", "Content-Length: 4\r\n", "AB", "CD"},
		{"expect-success-before-continue", "Expect: 100-continue\r\nContent-Length: 4\r\n", "", "ABCD"},
		{"chunked", "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\nTrailer: X-Done\r\n", "2;part=1\r\nAB\r\n", "2\r\nCD\r\n0\r\nX-Done: yes\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				peer, relay := openRewritePair(t, "POST /upload HTTP/1.1\r\nHost: public.example\r\n"+tc.fields+"\r\n")
				r := bufio.NewReader(relay)
				h := expectRewrittenHead(t, r, "POST /upload HTTP/1.1")
				if tc.first != "" {
					if h.Get("Expect") != "" {
						deliverRewriteResponse(t, relay, peer, "HTTP/1.1 100 Continue\r\n\r\n")
					}
					wrote := writeRewriteBytes(peer, tc.first)
					expectRewriteBytes(t, r, tc.first)
					if err := <-wrote; err != nil {
						t.Fatal(err)
					}
				}
				deliverRewriteResponse(t, relay, peer, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
				synctest.Wait() // let the response observer finish before the upload resumes
				wrote := writeRewriteBytes(peer, tc.last+next)
				expectRewriteBytes(t, r, tc.last)
				expectRewrittenHead(t, r, "GET /again HTTP/1.1")
				if err := <-wrote; err != nil {
					t.Fatal(err)
				}
				deliverRewriteResponse(t, relay, peer, "HTTP/1.1 204 No Content\r\n\r\n")
			})
		})
	}
}

func TestHTTPHostSwitchDecisionAndReadAhead(t *testing.T) {
	const prior = "HEAD /prior HTTP/1.1\r\nHost: old\r\n\r\n"
	const next = "GET /after HTTP/1.1\r\nHost: old\r\n\r\n"
	const binary = "\x00\xff\r\n\r\nGET /opaque HTTP/1.1\r\nHost: unchanged\r\n\r\n"
	const priorReply = "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"
	const interim = "HTTP/1.1 103 Early Hints\r\n\r\n"
	for _, tc := range []struct {
		name, line, extra, success string
	}{
		{"upgrade", "GET /ws HTTP/1.1", "Connection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"},
		{"connect", "CONNECT target.example:443 HTTP/1.1", "", "HTTP/1.1 200 Connected\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n"},
	} {
		for _, accept := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/accept=%t", tc.name, accept), func(t *testing.T) {
				payload := next
				if accept {
					payload = binary
				}
				peer, relay := openRewritePair(t, prior+tc.line+"\r\nHost: old\r\n"+tc.extra+"\r\n"+payload)
				r := bufio.NewReader(relay)
				expectRewrittenHead(t, r, "HEAD /prior HTTP/1.1")
				expectRewrittenHead(t, r, tc.line)
				deliverRewriteResponse(t, relay, peer, priorReply+interim)
				// An expired read deadline deterministically checks that the
				// relay has retained the early bytes until the final response.
				if err := relay.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := r.ReadByte(); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("read before switch decision = %v", err)
				}
				if err := relay.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if accept {
					deliverRewriteResponse(t, relay, peer, tc.success+binary)
					expectRewriteBytes(t, r, binary)
					wrote := writeRewriteBytes(peer, next)
					expectRewriteBytes(t, r, next)
					if err := <-wrote; err != nil {
						t.Fatal(err)
					}
					deliverRewriteResponse(t, relay, peer, binary)
				} else {
					deliverRewriteResponse(t, relay, peer, "HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nno\r\n0\r\n\r\n")
					expectRewrittenHead(t, r, "GET /after HTTP/1.1")
					deliverRewriteResponse(t, relay, peer, "HTTP/1.1 204 No Content\r\n\r\n")
				}
			})
		}
	}
}

func TestHTTPHostUpgradeWithBlockedResponseWriter(t *testing.T) {
	const first = "GET /first HTTP/1.1\r\nHost: old\r\n\r\n"
	const get = "GET /ws HTTP/1.1\r\nHost: old\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	const ack = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	const clientData = "\x81\x01a"
	serverData := strings.Repeat("frame", 16<<10)
	peer, relay := openRewritePair(t, first+get)
	r := bufio.NewReader(relay)
	expectRewrittenHead(t, r, "GET /first HTTP/1.1")
	expectRewrittenHead(t, r, "GET /ws HTTP/1.1")
	deliverRewriteResponse(t, relay, peer, "HTTP/1.1 204 No Content\r\n\r\n")
	wroteServer := writeRewriteBytes(relay, ack+serverData)
	expectRewriteBytes(t, peer, ack)
	// net.Pipe still has the service Write blocked on its server payload.
	// The client sends a frame before it reads that pending payload.
	wroteClient := writeRewriteBytes(peer, clientData)
	expectRewriteBytes(t, r, clientData)
	if err := <-wroteClient; err != nil {
		t.Fatal(err)
	}
	expectRewriteBytes(t, peer, serverData)
	if err := <-wroteServer; err != nil {
		t.Fatal(err)
	}
}

func TestHTTPHostUnmatchedUpgradeDoesNotReleaseEarlyBytes(t *testing.T) {
	const get = "GET /switch HTTP/1.1\r\nHost: old\r\nConnection: Upgrade\r\nUpgrade: Example/v1\r\n\r\n"
	peer, relay := openRewritePair(t, get+"\x00early")
	r := bufio.NewReader(relay)
	expectRewrittenHead(t, r, "GET /switch HTTP/1.1")
	drained := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, peer)
		close(drained)
	}()
	wrote := writeRewriteBytes(relay, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example/v2\r\n\r\n")
	if b, err := r.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unmatched switch returned byte %q, err %v", b, err)
	}
	<-wrote
	<-drained
}

func TestHTTPHostProbeReplayAndBufferedFirstBody(t *testing.T) {
	for _, input := range []string{
		"\x16\x03\x01\x00\x04data",
		"PING a b\r\nHost: original\r\n\r\n",
		"BANNER HTTP/1.1\r\nwelcome\r\n\r\n",
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"GET /incomplete",
		"PING data HTTP/1.banner\r\n",
	} {
		peer, relay := openRewritePair(t, input)
		expectRewriteBytes(t, relay, input)
		const tail = "\r\n\r\nmore"
		wrote := writeRewriteBytes(peer, tail)
		expectRewriteBytes(t, relay, tail)
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
	}
	_, relay := openRewritePair(t, "POST / HTTP/1.1\r\nHost: old\r\nContent-Length: 4\r\n\r\nBODY")
	b := make([]byte, 1024)
	n, err := relay.Read(b)
	if err != nil || !strings.HasSuffix(string(b[:n]), "\r\n\r\nBODY") {
		t.Fatalf("first read did not preserve coalesced fixed body: %q, %v", b[:n], err)
	}
}

func TestHTTPHostFirstReadInterrupted(t *testing.T) {
	for _, event := range []string{"greeting", "idle-greeting", "peer-eof", "stop", "read-deadline", "ambiguous-read-deadline"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				partial := "GET / HTTP/1.1\r\nHost: partial"
				if event == "peer-eof" {
					partial = "GET /uncertain"
				} else if event == "ambiguous-read-deadline" {
					partial = "GE"
				}
				first := partial
				if event == "idle-greeting" {
					first = ""
				}
				peer, relay := openRewritePair(t, first)
				buf := make([]byte, len(partial))
				done := make(chan error, 1)
				go func() {
					_, err := io.ReadFull(relay, buf)
					done <- err
				}()
				synctest.Wait()
				switch event {
				case "greeting", "idle-greeting":
					deliverRewriteResponse(t, relay, peer, "220 ready\r\n")
					if event == "idle-greeting" {
						if _, err := io.WriteString(peer, partial); err != nil {
							t.Fatal(err)
						}
					}
					if err := <-done; err != nil || string(buf) != partial {
						t.Fatalf("buffered client bytes after greeting = %q, %v", buf, err)
					}
					wrote := writeRewriteBytes(peer, "\r\n\r\n")
					expectRewriteBytes(t, relay, "\r\n\r\n")
					if err := <-wrote; err != nil {
						t.Fatal(err)
					}
				case "peer-eof":
					if err := peer.Close(); err != nil {
						t.Fatal(err)
					}
					if err := <-done; err != nil || string(buf) != partial {
						t.Fatalf("client bytes before EOF = %q, %v", buf, err)
					}
					if _, err := relay.Read(buf); err != io.EOF {
						t.Fatalf("after buffered prefix: %v, want EOF", err)
					}
				case "stop":
					if err := relay.Close(); err != nil {
						t.Fatal(err)
					}
					if err := <-done; err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("pending first head after close: %v", err)
					}
				case "read-deadline", "ambiguous-read-deadline":
					if err := relay.SetReadDeadline(time.Now()); err != nil {
						t.Fatal(err)
					}
					if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("pending first head at caller deadline: %v", err)
					}
					if err := relay.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
						t.Fatal(err)
					}
					tail := "\r\n\r\n"
					if event == "ambiguous-read-deadline" {
						tail = "T / HTTP/1.1\r\nHost: public.example\r\n\r\n"
					}
					wrote := writeRewriteBytes(peer, tail)
					expectRewrittenHead(t, bufio.NewReader(relay), "GET / HTTP/1.1")
					if err := <-wrote; err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

func TestHTTPHostRejectsInvalidSubsequentFraming(t *testing.T) {
	const first = "GET / HTTP/1.1\r\nHost: old\r\n\r\n"
	for _, tc := range []struct{ name, fields string }{
		{"over-limit", "X-Padding: " + strings.Repeat("a", 64<<10) + "\r\n"},
		{"length-and-transfer", "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n"},
		{"conflicting-lengths", "Content-Length: 1\r\nContent-Length: 2\r\n"},
		{"identity-in-trailer", "Transfer-Encoding: chunked\r\nTrailer: X-Real-IP\r\n"},
		{"identity-in-connection", "Connection: X-Forwarded-For\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, relay := openRewritePair(t, first)
			r := bufio.NewReader(relay)
			expectRewrittenHead(t, r, "GET / HTTP/1.1")
			wrote := writeRewriteBytes(peer, "POST / HTTP/1.1\r\nHost: old\r\n"+tc.fields+"\r\n")
			if b, err := r.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("invalid request returned byte %q, err %v", b, err)
			}
			<-wrote // a bounded read can close the pipe before accepting the last bytes
		})
	}
}
