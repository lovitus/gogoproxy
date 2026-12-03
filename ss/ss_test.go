package ss

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

type chunkWriter struct {
	bytes.Buffer
	max int
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.Buffer.Write(p)
}

func TestStreamCipherRoundTrip(t *testing.T) {
	methods := []string{
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"bf-cfb", "cast5-cfb", "des-cfb",
		"rc4-md5", "rc4-md5-6",
		"chacha20", "chacha20-ietf", "salsa20", "xchacha20",
	}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			clientSpec, err := NewCipherSpec(method, "secret")
			if err != nil {
				t.Fatal(err)
			}
			serverSpec, err := NewCipherSpec(method, "secret")
			if err != nil {
				t.Fatal(err)
			}

			errCh := make(chan error, 1)
			go func() {
				server, err := WrapServerConn(serverRaw, serverSpec)
				if err != nil {
					errCh <- err
					return
				}
				target, err := ReadAddr(server)
				if err != nil {
					errCh <- err
					return
				}
				if target != "example.com:443" {
					errCh <- io.ErrUnexpectedEOF
					return
				}
				buf := make([]byte, 4)
				if _, err := io.ReadFull(server, buf); err != nil {
					errCh <- err
					return
				}
				_, err = server.Write(buf)
				errCh <- err
			}()

			client, err := WrapClientConn(clientRaw, clientSpec)
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteAddr(client, "example.com:443"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(client, buf); err != nil {
				t.Fatal(err)
			}
			if string(buf) != "ping" {
				t.Fatalf("echo = %q", string(buf))
			}
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAllDocumentedMethodsAreSupported(t *testing.T) {
	methods := []string{
		"aes-128-cfb", "aes-128-ctr", "aes-128-gcm",
		"aes-192-cfb", "aes-192-ctr", "aes-192-gcm",
		"aes-256-cfb", "aes-256-ctr", "aes-256-gcm",
		"bf-cfb", "cast5-cfb", "chacha20", "chacha20-ietf",
		"chacha20-ietf-poly1305", "des-cfb", "rc4-md5", "rc4-md5-6",
		"salsa20", "xchacha20",
	}
	for _, method := range methods {
		if !Supported(method) {
			t.Errorf("documented method %q is not supported", method)
			continue
		}
		if _, err := NewCipherSpec(method, "password"); err != nil {
			t.Errorf("NewCipherSpec(%q): %v", method, err)
		}
	}
}

func TestAddressEncodingRejectsEmptyHostAndZeroPort(t *testing.T) {
	for _, target := range []string{":443", "example.com:0"} {
		if _, err := AddrBytes(target); err == nil {
			t.Fatalf("AddrBytes(%q) succeeded", target)
		}
	}
	for _, encoded := range [][]byte{
		{0x03, 0x00, 0x01, 0xbb},
		{0x01, 127, 0, 0, 1, 0, 0},
	} {
		if _, err := ReadAddr(bytes.NewReader(encoded)); err == nil {
			t.Fatalf("ReadAddr(%x) succeeded", encoded)
		}
	}
}

func TestWriteAddrHandlesShortWrites(t *testing.T) {
	w := &chunkWriter{max: 2}
	if err := WriteAddr(w, "example.com:443"); err != nil {
		t.Fatal(err)
	}
	want, err := AddrBytes("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), want) {
		t.Fatalf("encoded address = %x, want %x", w.Bytes(), want)
	}
}

func TestStreamConnZeroLengthIODoesNotStartCipher(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	spec, err := NewCipherSpec("aes-128-cfb", "secret")
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := WrapClientConn(clientRaw, spec)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := wrapped.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = %d, %v", n, err)
	}
	if n, err := wrapped.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v", n, err)
	}
	_ = serverRaw.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	var one [1]byte
	if _, err := serverRaw.Read(one[:]); err == nil {
		t.Fatal("zero-length write emitted a cipher IV")
	}
}

func TestWrapRejectsMalformedCipherSpec(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, err := WrapClientConn(client, CipherSpec{Method: "aes-128-cfb", Key: make([]byte, 16), IVLen: 8}); err == nil {
		t.Fatal("accepted malformed cipher parameters")
	}
}

func FuzzSplitPacket(f *testing.F) {
	f.Add([]byte{0x01, 127, 0, 0, 1, 0, 80, 'x'})
	f.Add([]byte{0x03, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187})
	f.Add([]byte{0x04})
	f.Fuzz(func(t *testing.T, packet []byte) {
		_, _, _ = SplitPacket(packet)
	})
}

func TestSalsa20StreamPreservesPartialBlockState(t *testing.T) {
	key := make([]byte, 32)
	iv := make([]byte, 8)
	enc, err := newSalsa20Stream(key, iv)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := newSalsa20Stream(key, iv)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("a payload deliberately split at unrelated boundaries")
	ciphertext := make([]byte, len(plain))
	enc.XORKeyStream(ciphertext[:7], plain[:7])
	enc.XORKeyStream(ciphertext[7:], plain[7:])
	decoded := make([]byte, len(plain))
	dec.XORKeyStream(decoded[:19], ciphertext[:19])
	dec.XORKeyStream(decoded[19:], ciphertext[19:])
	if string(decoded) != string(plain) {
		t.Fatalf("decoded = %q", decoded)
	}
}

func TestLegacyPacketCipherRoundTrip(t *testing.T) {
	methods := []string{
		"aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
		"aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
		"bf-cfb", "cast5-cfb", "des-cfb", "rc4-md5", "rc4-md5-6",
		"chacha20", "chacha20-ietf", "salsa20", "xchacha20",
	}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			clientRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer clientRaw.Close()
			serverRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer serverRaw.Close()
			spec, err := NewCipherSpec(method, "secret")
			if err != nil {
				t.Fatal(err)
			}
			client, err := WrapPacketConn(clientRaw, spec)
			if err != nil {
				t.Fatal(err)
			}
			server, err := WrapPacketConn(serverRaw, spec)
			if err != nil {
				t.Fatal(err)
			}
			_ = client.SetDeadline(time.Now().Add(time.Second))
			_ = server.SetDeadline(time.Now().Add(time.Second))
			if _, err := client.WriteTo([]byte("payload"), server.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 64)
			n, addr, err := server.ReadFrom(data)
			if err != nil {
				t.Fatal(err)
			}
			if string(data[:n]) != "payload" {
				t.Fatalf("payload = %q", data[:n])
			}
			if _, err := server.WriteTo([]byte("response"), addr); err != nil {
				t.Fatal(err)
			}
			n, _, err = client.ReadFrom(data)
			if err != nil {
				t.Fatal(err)
			}
			if string(data[:n]) != "response" {
				t.Fatalf("response = %q", data[:n])
			}
		})
	}
}

func TestAEADRoundTripSubprocess(t *testing.T) {
	if os.Getenv("SS_AEAD_SERVER") == "1" {
		runAEADServer(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run", "TestAEADRoundTripSubprocess")
	cmd.Env = append(os.Environ(), "SS_AEAD_SERVER=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		t.Fatal("child did not print listen address")
	}
	addr := scanner.Text()

	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := NewCipherSpec("chacha20-ietf-poly1305", "secret")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := WrapClientConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteAddr(conn, "example.com:443"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", string(buf))
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestAEADPacketConnSupported(t *testing.T) {
	raw, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := NewCipherSpec("aes-256-gcm", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WrapPacketConn(raw, spec); err != nil {
		t.Fatal(err)
	}
}

func runAEADServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, ln.Addr().String())
	raw, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	spec, err := NewCipherSpec("chacha20-ietf-poly1305", "secret")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := WrapServerConn(raw, spec)
	if err != nil {
		t.Fatal(err)
	}
	target, err := ReadAddr(conn)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:443" {
		t.Fatalf("target = %q", target)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(buf); err != nil {
		t.Fatal(err)
	}
}
