package utils

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const httpHostHeadLimit = 64 << 10

var (
	errHTTPHeadLimit = errors.New("HTTP header exceeds 64 KiB")
	errOtherProtocol = errors.New("not an HTTP/1 request")
)

// Peek leaves the body and any pipelined messages in the same reader that
// net/http will use. During initial detection, bound only an idle, ambiguous
// request line. A complete HTTP/1 request line retires that internal deadline.
func peekHTTPHostHead(r *bufio.Reader, probe func(time.Time) error) ([]byte, error) {
	scanned := 0
	lineSeen := false
	for {
		_, err := r.Peek(scanned + 1)
		data, _ := r.Peek(r.Buffered())
		start := max(0, scanned-3)
		end := bytes.Index(data[start:], []byte("\r\n\r\n"))
		if probe != nil && len(data) > scanned {
			if data[0] <= ' ' || data[0] >= 0x7f {
				return nil, errOtherProtocol
			}
			until := time.Now().Add(500 * time.Millisecond)
			if !lineSeen {
				if eol := bytes.Index(data[start:], []byte("\r\n")); eol >= 0 {
					lineSeen = true
					confirmed, lineErr := classifyHTTPHostLine(data[:start+eol], end >= 0)
					if lineErr != nil {
						return nil, lineErr
					}
					if confirmed {
						until = time.Time{}
					}
				}
			}
			if err := probe(until); err != nil {
				return nil, err
			}
			if until.IsZero() {
				probe = nil
			}
		}
		if end >= 0 {
			return data[:start+end+4], nil
		}
		if len(data) >= httpHostHeadLimit {
			if probe != nil && !bytes.ContainsRune(data, ' ') {
				// An opaque stream can contain a long printable run without
				// ever starting an HTTP request line.
				return nil, errOtherProtocol
			}
			return nil, errHTTPHeadLimit
		}
		if err != nil {
			if err == io.EOF && len(data) != 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		scanned = len(data)
	}
}

func classifyHTTPHostLine(line []byte, completeHead bool) (bool, error) {
	method, rest, _ := bytes.Cut(line, []byte(" "))
	target, version, _ := bytes.Cut(rest, []byte(" "))
	if len(method) == 0 || len(target) == 0 || !bytes.HasPrefix(version, []byte("HTTP/1.")) {
		return false, errOtherProtocol
	}
	if completeHead {
		// beginRequest validates the entire message before emitting any bytes.
		return true, nil
	}
	if bytes.ContainsAny(line, "\r\n") {
		return false, nil
	}
	// With a fragmented head, use the real request grammar before retiring
	// the ambiguity deadline. Leave the actual input untouched.
	r := bufio.NewReader(io.MultiReader(bytes.NewReader(line), strings.NewReader("\r\n\r\n")))
	req, err := http.ReadRequest(r)
	return err == nil && req.ProtoMajor == 1 && req.ProtoMinor <= 1, nil
}

// net/http accepts some historical syntax and removes Content-Length in the
// presence of Transfer-Encoding. Reject ambiguity before forwarding raw bytes.
func validateHTTPHostHead(head []byte) error {
	line, fields, _ := bytes.Cut(head, []byte("\r\n"))
	if bytes.ContainsAny(line, "\r\n") {
		return errors.New("invalid HTTP start line")
	}
	http10 := bytes.HasPrefix(line, []byte("HTTP/1.0 ")) || bytes.HasSuffix(line, []byte(" HTTP/1.0"))
	var length, transfer bool
	for len(fields) > 2 {
		line, fields, _ = bytes.Cut(fields, []byte("\r\n"))
		name, _, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(name) == 0 || bytes.ContainsAny(name, " \t") || bytes.ContainsAny(line, "\r\n") {
			return errors.New("invalid HTTP field line")
		}
		switch {
		case bytes.EqualFold(name, []byte("Content-Length")):
			if length {
				return errors.New("duplicate HTTP Content-Length")
			}
			length = true
		case bytes.EqualFold(name, []byte("Transfer-Encoding")):
			transfer = true
		}
	}
	if transfer && length {
		return errors.New("ambiguous HTTP message length")
	}
	if transfer && http10 {
		return errors.New("Transfer-Encoding on HTTP/1.0 message")
	}
	return nil
}

func readHTTPHostResponse(r *bufio.Reader, head []byte, method string) (*http.Response, error) {
	req := &http.Request{Method: method}
	if method == http.MethodConnect {
		line, fields, _ := bytes.Cut(head, []byte("\r\n"))
		_, status, _ := bytes.Cut(line, []byte(" "))
		code, _, _ := bytes.Cut(bytes.TrimLeft(status, " "), []byte(" "))
		if len(code) == 3 && code[0] == '2' {
			// RFC 9110 section 9.3.6: all length/transfer fields on a
			// successful CONNECT must be ignored, even when conflicting.
			var filtered bytes.Buffer
			filtered.Write(line)
			filtered.WriteString("\r\n")
			for len(fields) > 2 {
				line, fields, _ = bytes.Cut(fields, []byte("\r\n"))
				name, _, _ := bytes.Cut(line, []byte(":"))
				if !bytes.EqualFold(name, []byte("Content-Length")) && !bytes.EqualFold(name, []byte("Transfer-Encoding")) {
					filtered.Write(line)
					filtered.WriteString("\r\n")
				}
			}
			filtered.WriteString("\r\n")
			if err := validateHTTPHostHead(filtered.Bytes()); err != nil {
				return nil, err
			}
			resp, err := http.ReadResponse(bufio.NewReader(&filtered), req)
			if err == nil {
				_, err = r.Discard(len(head))
			}
			return resp, err
		}
	}
	if err := validateHTTPHostHead(head); err != nil {
		return nil, err
	}
	return http.ReadResponse(r, req)
}

func httpHostIdentityField(name string) bool {
	return strings.EqualFold(name, "Host") || strings.EqualFold(name, "X-Real-IP") || strings.EqualFold(name, "X-Forwarded-For")
}

func validHTTPHostTrailers(trailers http.Header) error {
	for name := range trailers {
		if httpHostIdentityField(name) || strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding") {
			return errors.New("routing or framing field in HTTP trailer")
		}
	}
	return nil
}

func rewrittenHTTPHostHead(head []byte, req *http.Request, host, ip string) []byte {
	line, fields, _ := bytes.Cut(head, []byte("\r\n"))
	out := make([]byte, 0, len(head)+len(host)+2*len(ip)+48)
	if req.Method != http.MethodConnect && req.URL.IsAbs() && req.URL.Host != "" {
		// With absolute-form, origin servers use the URI authority even if a
		// different Host field is present. CONNECT's authority is its target.
		target := *req.URL
		target.Host, target.User = host, nil
		out = append(out, req.Method+" "+target.String()+" "+req.Proto...)
	} else {
		out = append(out, line...)
	}
	out = append(out, "\r\n"...)
	for len(fields) > 2 {
		line, fields, _ = bytes.Cut(fields, []byte("\r\n"))
		name, _, _ := bytes.Cut(line, []byte(":"))
		if !httpHostIdentityField(string(name)) {
			out = append(out, line...)
			out = append(out, "\r\n"...)
		}
	}
	out = append(out, "Host: "+host+"\r\n"...)
	if ip != "" {
		out = append(out, "X-Real-IP: "+ip+"\r\nX-Forwarded-For: "+ip+"\r\n"...)
	}
	return append(out, "\r\n"...)
}

func headerHasHTTPToken(header http.Header, field, token string) bool {
	for _, value := range header.Values(field) {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func httpProtocolList(h http.Header) map[string]struct{} {
	const tokens = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~"
	protocols := make(map[string]struct{})
	for _, value := range h.Values("Upgrade") {
		for part := range strings.SplitSeq(value, ",") {
			part = strings.Trim(part, " \t")
			if part == "" {
				continue
			}
			name, version, hasVersion := strings.Cut(part, "/")
			if name == "" || strings.Trim(name, tokens) != "" || (hasVersion && (version == "" || strings.Trim(version, tokens) != "")) {
				return nil
			}
			protocols[strings.ToLower(name)+"/"+version] = struct{}{}
		}
	}
	return protocols
}

func matchedHTTPUpgrade(offered map[string]struct{}, h http.Header) bool {
	selected := httpProtocolList(h)
	if len(selected) == 0 || !headerHasHTTPToken(h, "Connection", "upgrade") {
		return false
	}
	for protocol := range selected {
		if _, ok := offered[protocol]; !ok {
			return false
		}
	}
	return true
}

// While net/http reads a chunked body, mirror the wire bytes, including
// extensions and trailers. The parser may prefetch into the next request.
type httpHostWire struct {
	src    io.Reader
	record *bytes.Buffer
}

func (w *httpHostWire) beginChunked(buffered []byte) {
	w.record = bytes.NewBuffer(bytes.Clone(buffered))
}

func (w *httpHostWire) Read(p []byte) (int, error) {
	if w.record != nil {
		// Bounds one parser step including read-ahead, chunk metadata and
		// trailers. Bytes already returned to the relay leave this window.
		left := 4*httpHostHeadLimit - w.record.Len()
		if left <= 0 {
			return 0, errors.New("HTTP chunk metadata exceeds the wire buffer limit")
		}
		p = p[:min(len(p), left)]
	}
	n, err := w.src.Read(p)
	if w.record != nil {
		w.record.Write(p[:n])
	}
	return n, err
}
