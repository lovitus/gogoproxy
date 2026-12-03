package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // WebSocket opening handshake per RFC 6455.
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"goproxy/utils"

	"github.com/golang/snappy"
)

// Generated outside Go using OpenSSL enc, independent EVP_BytesToKey/MD5
// for WS and PBKDF2-HMAC-SHA256 with the release salt for -z/-Z. Both
// directions start fresh and the messages cross the AES block boundary.
func TestV152TransportWithIndependentPeer(t *testing.T) {
	const clientText = "client bytes across two AES blocks"
	const serverText = "server bytes after HTTP upgrade"
	const customClient = "0c709bd2e6acce13dfc03b8bbd57c377be3f3eeb8a7c64e8de8ce055d59639b9f9a7"
	const customServer = "1c7980c1edaace13dfc03b8bbd57c671cb18c114963c4217ba4a1f258d8e8f"
	cases := []struct {
		name             string
		opts             Options
		client, server   string
	}{
		{"ws-default", Options{Type: "ws"}, "baaceb5d0e15bc5f0ced19de9fe3e51c88c2caab5bdd3e8fba2c2870242a6a20a7ba", "aaa5f04e0513bc5f0ced19de9fe3e01a0c75884829900dbf2ef62a1c59f014"},
		{"tcps-default", Options{Type: "tcps"}, "baaceb5d0e15bc5f0ced19de9fe3e51c88c2caab5bdd3e8fba2c2870242a6a20a7ba", "aaa5f04e0513bc5f0ced19de9fe3e01a0c75884829900dbf2ef62a1c59f014"},
		{"ws-explicit", Options{Type: "ws", WSCipher: utils.WSCipherConfig{Method: "aes-128-ctr", Password: "fixture-ws"}}, "ee85e2d714b695ae31db0c164edbf17920b6f76358c1abcb484c1f6d16edec9a0fc9", "fe8cf9c41fb095ae31db0c164edbf47f2ab7a40b78e294cb7c792b3f15e5e6"},
		{"conncrypt", Options{Type: "tcp", EncryptKey: "fixture-conncrypt"}, customClient, customServer},
		{"conncrypt-snappy", Options{Type: "tcp", EncryptKey: "fixture-conncrypt", Compress: true}, customClient, customServer},
	}
	for _, tc := range cases {
		for _, role := range []string{"dial", "listen"} {
			t.Run(tc.name+"/"+role, func(t *testing.T) {
				dial := role == "dial"
				send, receive := serverText, clientText
				sendHex, receiveHex := tc.server, tc.client
				if !dial {
					send, receive = clientText, serverText
					sendHex, receiveHex = tc.client, tc.server
				}
				incoming, err := hex.DecodeString(sendHex)
				if err != nil {
					t.Fatal(err)
				}
				outgoing, err := hex.DecodeString(receiveHex)
				if err != nil {
					t.Fatal(err)
				}
				end := time.Now().Add(5 * time.Second)
				ctx, cancel := context.WithDeadline(context.Background(), end)
				defer cancel()
				var ln net.Listener
				if dial {
					ln, err = net.Listen("tcp4", "127.0.0.1:0")
				} else {
					factory, e := NewListener(tc.opts)
					if e != nil {
						t.Fatal(e)
					}
					ln, err = factory.Listen(ctx, "127.0.0.1:0")
				}
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				guard := context.AfterFunc(ctx, func() { _ = ln.Close() })
				defer guard()
				type result struct {
					conn net.Conn
					err error
				}
				candidate := make(chan result, 1)
				var peer net.Conn
				if dial {
					d, err := NewDialer(tc.opts)
					if err != nil {
						t.Fatal(err)
					}
					go func() {
						c, err := d.Dial(ctx, ln.Addr().String())
						candidate <- result{c, err}
					}()
					peer, err = ln.Accept()
					if err != nil {
						t.Fatal(err)
					}
				} else {
					peer, err = (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					go func() {
						c, err := ln.Accept()
						candidate <- result{c, err}
					}()
				}
				defer peer.Close()
				_ = peer.SetDeadline(end)
				br := bufio.NewReader(peer)
				if tc.opts.Type == "ws" {
					peerUpgrade(t, peer, br, dial, incoming)
				} else if tc.opts.Compress {
					w := snappy.NewBufferedWriter(peer)
					if _, err := w.Write(incoming); err != nil {
						t.Fatal(err)
					}
					if err := w.Close(); err != nil {
						t.Fatal(err)
					}
				} else if _, err := peer.Write(incoming); err != nil {
					t.Fatal(err)
				}
				res := <-candidate
				if res.err != nil {
					t.Fatal(res.err)
				}
				defer res.conn.Close()
				readCompressionMessage(t, res.conn, send, end)
				writeCompressionMessage(t, res.conn, receive[:3], end)
				writeCompressionMessage(t, res.conn, receive[3:], end)
				var wire io.Reader = br
				if tc.opts.Compress {
					wire = snappy.NewReader(br)
				}
				got := make([]byte, len(outgoing))
				if _, err := io.ReadFull(wire, got); err != nil || !bytes.Equal(got, outgoing) {
					t.Fatalf("ciphertext %x, want %x, err %v", got, outgoing, err)
				}
			})
		}
	}
}

func peerUpgrade(t *testing.T, peer net.Conn, br *bufio.Reader, candidateDials bool, data []byte) {
	t.Helper()
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	if candidateDials {
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != "GET" || req.Header.Get("Upgrade") != "websocket" {
			t.Fatalf("upgrade request %v, err %v", req, err)
		}
		key = req.Header.Get("Sec-WebSocket-Key")
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	head := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", peer.RemoteAddr(), key)
	if candidateDials {
		head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
	}
	if _, err := peer.Write(append([]byte(head), data...)); err != nil {
		t.Fatal(err)
	}
	if !candidateDials {
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != accept {
			t.Fatalf("upgrade response %v, err %v", resp, err)
		}
	}
}
