package utils

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// net/http populates trailers while reading the final chunk. Filter both the
// declaration and the values that Request.Write sees when the body reaches EOF.
type proxyTrailerBody struct {
	io.ReadCloser
	trailers *http.Header
	remove   []string
}

func (b *proxyTrailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		for _, name := range b.remove {
			b.trailers.Del(name)
		}
	}
	return n, err
}

func removeHopHeaders(h http.Header) []string {
	remove := []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Proxy-Host", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}
	for _, value := range h.Values("Connection") {
		for name := range strings.SplitSeq(value, ",") {
			remove = append(remove, strings.TrimSpace(name))
		}
	}
	for _, name := range remove {
		h.Del(name)
	}
	return remove
}

// CanForwardHTTPProxyRequest reports whether WriteProxy can send this request
// directly to a forward proxy using its original HTTP authority.
func CanForwardHTTPProxyRequest(req *http.Request) bool {
	if req == nil || req.Method == http.MethodConnect || req.URL == nil ||
		(req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "http")) ||
		req.URL.User != nil || req.URL.Opaque != "" || req.URL.Path == "*" {
		return false
	}
	authority := req.Host
	if authority == "" {
		authority = req.URL.Host
	}
	// WriteProxy strips an IPv6 zone and does not bracket an unbracketed
	// literal. Use the already normalized CONNECT target in both cases.
	if strings.HasPrefix(authority, "[") {
		return !strings.Contains(authority, "%")
	}
	return strings.Count(authority, ":") <= 1
}

// ForwardHTTPRequest forwards one authenticated HTTP/1 exchange. An origin can
// send an informational or final response while the client is still uploading.
func ForwardHTTPRequest(ctx context.Context, client, origin net.Conn, req *http.Request, rate int64, shared *ByteRateLimiter, traffic *TrafficCounter, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if strings.EqualFold(req.URL.Scheme, "https") {
		// The TCP destination may have been rewritten or reached via CONNECT.
		// Authenticate the origin named by the client before sending its request.
		secure := tls.Client(origin, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: req.URL.Hostname()})
		handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
		err := secure.HandshakeContext(handshakeCtx)
		cancel()
		if err != nil {
			_ = origin.Close()
			if ctx.Err() == nil {
				_ = WriteProxyStatus(client, http.StatusBadGateway)
			}
			traffic.Finish(0)
			return fmt.Errorf("verify HTTPS origin: %w", err)
		}
		origin = secure
	}
	var offered map[string]struct{}
	var upgrade string
	if headerHasHTTPToken(req.Header, "Connection", "upgrade") {
		offered = httpProtocolList(req.Header)
		if len(offered) != 0 {
			upgrade = strings.Join(req.Header.Values("Upgrade"), ", ")
		}
	}
	remove := removeHopHeaders(req.Header)
	if len(req.TransferEncoding) != 0 && req.Body != nil {
		for _, name := range remove {
			req.Trailer.Del(name)
		}
		req.Body = &proxyTrailerBody{ReadCloser: req.Body, trailers: &req.Trailer, remove: remove}
	}
	req.Close = upgrade == ""
	if upgrade != "" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", upgrade)
	}

	writeRequest := req.Write
	parent, forwardProxy := origin.(*httpForwardProxyConn)
	if forwardProxy {
		req.URL.Scheme = "http"
		if parent.authorization != "" {
			req.Header.Set("Proxy-Authorization", parent.authorization)
		}
		if !parent.disableProxyHost {
			proxyHost := req.Host
			if proxyHost == "" && req.URL != nil {
				proxyHost = req.URL.Host
			}
			if proxyHost != "" {
				req.Header.Set("Proxy-Host", proxyHost)
			}
		}
		writeRequest = req.WriteProxy
	}

	up := newTransferWriter(origin, rate, shared, traffic.Add)
	down := newTransferWriter(client, rate, shared, traffic.Add)
	uploadCtx, cancelUpload := context.WithCancel(ctx)
	up.ctx, down.ctx = uploadCtx, ctx
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = origin.Close()
	})
	defer stop()
	finalHeaders := make(chan struct{})
	var headerMu sync.Mutex
	var upgraded bool // published by closing finalHeaders
	finishHeaders := func(switching bool) {
		headerMu.Lock()
		defer headerMu.Unlock()
		upgraded = switching
		_ = origin.SetReadDeadline(time.Time{})
		close(finalHeaders)
	}
	requestDone := make(chan struct{})
	uploadDone := make(chan struct{})
	var uploadErr error
	go func() {
		defer close(uploadDone)
		uploadErr = writeRequest(up)
		close(requestDone)
		if uploadErr != nil {
			if half, ok := origin.(interface{ CloseWrite() error }); ok {
				_ = half.CloseWrite()
			}
		}
		// Start the response-header timeout after the upload. A slow upload
		// or a streaming response body does not consume this budget.
		headerMu.Lock()
		select {
		case <-finalHeaders:
		default:
			_ = origin.SetReadDeadline(time.Now().Add(timeout))
		}
		headerMu.Unlock()
		if upgrade == "" {
			return
		}
		select {
		case <-uploadCtx.Done():
			return
		case <-finalHeaders:
		}
		if !upgraded {
			return
		}
		if uploadErr != nil {
			_ = origin.Close()
			return
		}
		// Finish the HTTP body before consuming optimistic protocol data
		// from the same buffered reader. Downstream runs independently.
		_, err := io.Copy(up, client)
		if err == nil {
			if half, ok := origin.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		_ = origin.Close()
	}()
	interruptUpload := func() {
		cancelUpload()
		_ = client.SetReadDeadline(time.Now())
		_ = origin.SetWriteDeadline(time.Now())
	}
	defer func() {
		interruptUpload()
		_ = origin.Close()
		<-uploadDone
		traffic.Finish(up.written + down.written)
	}()

	remaining := ProxyHeaderLimit
	br := bufio.NewReader(origin)
	for {
		head, err := readHTTPHead(br, remaining)
		if err != nil {
			select {
			case <-requestDone:
				if uploadErr != nil {
					return fmt.Errorf("write HTTP request: %w", uploadErr)
				}
			default:
			}
			return fmt.Errorf("read HTTP response: %w", err)
		}
		remaining -= len(head)
		// net/http owns the body and trailer decoding. Replaying exactly the
		// parsed head leaves informational and upgraded bytes in br.
		message := bufio.NewReader(io.MultiReader(bytes.NewReader(head), br))
		resp, err := readHTTPHostResponse(message, head, req.Method)
		if err != nil {
			return fmt.Errorf("parse HTTP response: %w", err)
		}
		if resp.ProtoMajor != 1 || resp.ProtoMinor > 1 {
			return errors.New("unsupported HTTP response version")
		}
		// ReadResponse removes the entire Connection field when it contains
		// "close". Its other tokens still nominate headers and trailers.
		if resp.Close && len(resp.Header.Values("Connection")) == 0 {
			for line := range bytes.SplitSeq(head, []byte("\r\n")) {
				name, value, ok := bytes.Cut(line, []byte(":"))
				if ok && bytes.EqualFold(name, []byte("Connection")) {
					resp.Header.Add("Connection", string(bytes.TrimSpace(value)))
				}
			}
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if !matchedHTTPUpgrade(offered, resp.Header) {
				return errors.New("origin returned an unexpected HTTP upgrade")
			}
			selected := strings.Join(resp.Header.Values("Upgrade"), ", ")
			removeHopHeaders(resp.Header)
			resp.Header.Set("Connection", "Upgrade")
			resp.Header.Set("Upgrade", selected)
			finishHeaders(true)
			if err := writeInformational(down, resp); err != nil {
				return err
			}
			_, err := io.Copy(down, br)
			return err
		}
		if resp.StatusCode >= 200 {
			finishHeaders(false)
			// A streaming 2xx response can depend on the rest of the upload.
			// Keep both directions live until its response body is complete.
			if resp.StatusCode >= 300 {
				interruptUpload()
			}
			var challenges []string
			if forwardProxy && resp.StatusCode == http.StatusProxyAuthRequired {
				challenges = resp.Header.Values("Proxy-Authenticate")
			}
			remove := removeHopHeaders(resp.Header)
			for _, challenge := range challenges {
				resp.Header.Add("Proxy-Authenticate", challenge)
			}
			if len(resp.TransferEncoding) != 0 && resp.Body != nil {
				for _, name := range remove {
					resp.Trailer.Del(name)
				}
				resp.Body = &proxyTrailerBody{ReadCloser: resp.Body, trailers: &resp.Trailer, remove: remove}
			}
			resp.Close = true
			return resp.Write(down)
		}
		if resp.StatusCode < 100 {
			return errors.New("invalid HTTP response status")
		}
		removeHopHeaders(resp.Header)
		if err := writeInformational(down, resp); err != nil {
			return err
		}
	}
}

func writeInformational(dst io.Writer, resp *http.Response) error {
	resp.Header.Del("Content-Length")
	if _, err := fmt.Fprintf(dst, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status); err != nil {
		return err
	}
	if err := resp.Header.Write(dst); err != nil {
		return err
	}
	_, err := io.WriteString(dst, "\r\n")
	return err
}
