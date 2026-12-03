package http_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	httpproxy "goproxy/services/http"
	"goproxy/services/sps"

	"golang.org/x/net/dns/dnsmessage"
)

func TestForwardUploadAccountingAndDNSCache(t *testing.T) {
	for _, service := range []string{"http", "sps"} {
		for _, tc := range []struct{ name, mode, network, listen string }{
			{"normal", "normal", "tcp4", "127.0.0.1:0"},
			{"fast", "fast", "tcp4", "127.0.0.1:0"},
			{"bound-ipv6-dual-stack-dns", "normal", "tcp6", "[::1]:0"},
		} {
			t.Run(service+"/"+tc.name, func(t *testing.T) {
				dnsAddr, queries := serveAccountingDNS(t)
				reports := make(chan url.Values, 4)
				callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reports <- r.URL.Query()
					w.WriteHeader(http.StatusNoContent)
				}))
				defer callback.Close()
				origin, err := net.Listen(tc.network, tc.listen)
				if err != nil {
					t.Fatal(err)
				}
				defer origin.Close()
				addr := origin.Addr().(*net.TCPAddr)
				target := net.JoinHostPort("upload.example.test", strconv.Itoa(addr.Port))
				guard, err := net.Listen(tc.network, tc.listen)
				if err != nil {
					t.Fatal(err)
				}
				entry := guard.Addr().String()
				guard.Close()
				ttl := time.Minute
				if tc.mode == "fast" {
					ttl = 0
				}
				var proxy interface {
					Start(context.Context) error
					Stop()
				}
				if service == "http" {
					proxy, err = httpproxy.New(httpproxy.Config{
						LocalAddrs: []string{entry}, LocalType: "tcp", BindListen: tc.network == "tcp6",
						DNSAddresses: []string{dnsAddr}, DNSTTL: ttl,
						TrafficURL: callback.URL, TrafficMode: tc.mode, TrafficInterval: time.Hour,
					})
				} else {
					proxy, err = sps.New(sps.Config{
						LocalAddrs: []string{entry}, LocalType: "tcp", BindListen: tc.network == "tcp6",
						DNSAddresses: []string{dnsAddr}, DNSTTL: ttl,
						TrafficURL: callback.URL, TrafficMode: tc.mode, TrafficInterval: time.Hour,
					})
				}
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if err := proxy.Start(ctx); err != nil {
					t.Fatal(err)
				}
				defer proxy.Stop()

				var first int32
				for i := 0; i < 2; i++ {
					body := bytes.Repeat([]byte{byte(40 + i)}, 9307)
					answer := fmt.Sprintf("acknowledged upload %d", i)
					wantContinue := i == 1
					type observation struct {
						bytes int
						err   error
					}
					observed := make(chan observation, 1)
					go func() {
						n, err := receiveUpload(origin, target, body, answer, wantContinue)
						observed <- observation{n, err}
					}()
					client, err := net.DialTimeout("tcp", entry, 2*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer client.Close()
					_ = client.SetDeadline(time.Now().Add(5 * time.Second))
					expect := ""
					if wantContinue {
						expect = "Expect: 100-continue\r\n"
					}
					_, err = fmt.Fprintf(client, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n%s\r\n", target, target, len(body), expect)
					if err != nil {
						t.Fatal(err)
					}
					var wire bytes.Buffer
					reader := bufio.NewReader(io.TeeReader(client, &wire))
					if wantContinue {
						resp, err := http.ReadResponse(reader, nil)
						if err != nil || resp.StatusCode != http.StatusContinue {
							t.Fatalf("continue response = %v, %v", resp, err)
						}
						resp.Body.Close()
					}
					if _, err := client.Write(body); err != nil {
						t.Fatal(err)
					}
					resp, err := http.ReadResponse(reader, nil)
					if err != nil {
						t.Fatal(err)
					}
					reply, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					client.Close()
					if err != nil || resp.StatusCode != 200 || string(reply) != answer {
						t.Fatalf("response %d %q: %v", resp.StatusCode, reply, err)
					}
					select {
					case report := <-reports:
						obs := <-observed
						if obs.err != nil {
							t.Fatal(obs.err)
						}
						want := strconv.Itoa(obs.bytes + wire.Len())
						if report.Get("id") != service || report.Get("bytes") != want || report.Get("target_addr") != target {
							t.Fatalf("report = %v, want id=%s bytes=%s target=%s", report, service, want, target)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("no traffic report")
					}
					n := queries.Load()
					if i == 0 {
						first = n
						if first == 0 {
							t.Fatal("first request did not use configured DNS")
						}
					} else if ttl > 0 && n != first || ttl == 0 && n <= first {
						t.Fatalf("DNS query count after each request = %d, %d with TTL %s", first, n, ttl)
					}
				}
			})
		}
	}
}

func receiveUpload(origin net.Listener, target string, body []byte, answer string, expect bool) (int, error) {
	c, err := origin.Accept()
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var wire bytes.Buffer
	req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(c, &wire)))
	if err != nil {
		return 0, err
	}
	if req.Method != "POST" || req.Host != target || req.RequestURI != "/upload" {
		return 0, fmt.Errorf("unexpected request %s %s %s", req.Method, req.Host, req.RequestURI)
	}
	if expect {
		if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return 0, err
		}
	}
	data, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil || !bytes.Equal(data, body) {
		return 0, fmt.Errorf("read %d of %d request bytes, err %v", len(data), len(body), err)
	}
	_, err = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(answer), answer)
	return wire.Len(), err
}

func serveAccountingDNS(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var count atomic.Int32
	go func() {
		var buf [1500]byte
		for {
			n, peer, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			if q.Name.String() != "upload.example.test." {
				continue
			}
			count.Add(1)
			msg.Response = true
			if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
			} else if q.Type == dnsmessage.TypeAAAA {
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}}}
			}
			data, err := msg.Pack()
			if err == nil {
				_, _ = pc.WriteTo(data, peer)
			}
		}
	}()
	return pc.LocalAddr().String(), &count
}
