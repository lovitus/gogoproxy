package utils

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var logger = log.New(os.Stderr, "", log.LstdFlags)
var logging struct {
	sync.RWMutex
	file                      *os.File
	trace, debug, warn, nolog bool
}

func SetupLogging(logFile string, debug, warn bool) {
	SetupLoggingFull(logFile, false, debug, warn, false)
}

func SetupLoggingNoLog(logFile string, debug, warn, nolog bool) {
	SetupLoggingFull(logFile, false, debug, warn, nolog)
}

func SetupLoggingFull(logFile string, trace, debug, warn, nolog bool) {
	if trace {
		debug = true
	}
	logging.Lock()
	defer logging.Unlock()
	previous := logging.file
	logging.file = nil
	var out io.Writer = os.Stderr
	if nolog {
		out = io.Discard
	} else if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open log file: %v\n", err)
		} else {
			logging.file = f
			// A supervisor may already have redirected stderr to this file.
			fileInfo, fileErr := f.Stat()
			stderrInfo, stderrErr := os.Stderr.Stat()
			out = f
			if fileErr != nil || stderrErr != nil || !os.SameFile(fileInfo, stderrInfo) {
				out = io.MultiWriter(os.Stderr, f)
			}
		}
	}
	flags := log.LstdFlags
	if debug {
		flags = 0 // v15.2 formats fractional seconds to exactly three digits.
	}
	logger.SetOutput(out)
	logger.SetFlags(flags)
	logging.trace, logging.debug, logging.warn, logging.nolog = trace, debug, warn, nolog
	if previous != nil {
		_ = previous.Close()
	}
}

// DetachDaemonStderr switches logger output away from os.Stderr once a daemon
// child has acknowledged startup so it never writes to a closed parent pipe.
func DetachDaemonStderr() {
	logging.Lock()
	defer logging.Unlock()
	if logging.nolog || logging.file == nil {
		logger.SetOutput(io.Discard)
		return
	}
	logger.SetOutput(logging.file)
}

func writeLog(level, format string, args ...any) {
	logging.RLock()
	defer logging.RUnlock()
	if logging.nolog || logging.warn && (level == "INFO" || level == "DEBUG" || level == "TRACE") ||
		level == "DEBUG" && !logging.debug ||
		level == "TRACE" && !logging.trace {
		return
	}
	message := "[" + level + "] " + fmt.Sprintf(format, args...)
	if logging.debug {
		_, file, line, _ := runtime.Caller(2)
		message = fmt.Sprintf("%s %s:%d: %s", time.Now().Format("2006/01/02 15:04:05.000"), filepath.Base(file), line, message)
	}
	logger.Print(message)
}

func Info(format string, args ...any)  { writeLog("INFO", format, args...) }
func Warn(format string, args ...any)  { writeLog("WARN", format, args...) }
func Debug(format string, args ...any) { writeLog("DEBUG", format, args...) }
func Trace(format string, args ...any) { writeLog("TRACE", format, args...) }

func Fatal(format string, args ...any) {
	writeLog("FATAL", format, args...)
	os.Exit(1)
}

// ExpandAddrSpecs expands comma-separated listen address specs and port ranges.
// Examples:
//
//	:8081,:8082,:9000-9002 -> :8081 :8082 :9000 :9001 :9002
//	127.0.0.1:8000-8001    -> 127.0.0.1:8000 127.0.0.1:8001
func ExpandAddrSpecs(specs []string) ([]string, error) {
	var expanded []string
	for _, spec := range specs {
		for _, raw := range strings.Split(spec, ",") {
			part := strings.TrimSpace(raw)
			if part == "" {
				continue
			}
			addrs, err := expandOneAddr(part)
			if err != nil {
				return nil, err
			}
			expanded = append(expanded, addrs...)
		}
	}
	if len(expanded) == 0 {
		return nil, errors.New("no listen address configured")
	}
	return expanded, nil
}

func expandOneAddr(addr string) ([]string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			host, port = "", strings.TrimPrefix(addr, ":")
		} else {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}
	}
	if !strings.Contains(port, "-") {
		return []string{net.JoinHostPort(host, port)}, nil
	}
	bounds := strings.SplitN(port, "-", 2)
	start, err := strconv.Atoi(bounds[0])
	if err != nil {
		return nil, fmt.Errorf("invalid port range %q: %w", addr, err)
	}
	end, err := strconv.Atoi(bounds[1])
	if err != nil {
		return nil, fmt.Errorf("invalid port range %q: %w", addr, err)
	}
	if start < 1 || end > 65535 || start > end {
		return nil, fmt.Errorf("invalid port range %q", addr)
	}
	out := make([]string, 0, end-start+1)
	for p := start; p <= end; p++ {
		out = append(out, net.JoinHostPort(host, strconv.Itoa(p)))
	}
	return out, nil
}

// DecodeBase64Value decodes values prefixed with base64://.
func DecodeBase64Value(value string) ([]byte, bool, error) {
	const prefix = "base64://"
	const maxDecodedValueSize = 16 << 20
	if !strings.HasPrefix(value, prefix) {
		return nil, false, nil
	}
	encoded := strings.TrimPrefix(value, prefix)
	if base64.StdEncoding.DecodedLen(len(encoded)) > maxDecodedValueSize {
		return nil, true, fmt.Errorf("decoded base64 value exceeds %d bytes", maxDecodedValueSize)
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, true, fmt.Errorf("decode base64 value: %w", err)
	}
	return data, true, nil
}

// CopyConn copies data bidirectionally between two connections.
func CopyConn(a, b io.ReadWriteCloser) (aToB, bToA int64) {
	return CopyConnRate(a, b, 0)
}

// CopyConnRate copies bidirectionally and applies a per-direction byte/sec
// limit when rateLimit is greater than zero. It returns bytes copied from
// a->b and b->a respectively.
func CopyConnRate(a, b io.ReadWriteCloser, rateLimit int64) (aToB, bToA int64) {
	return CopyConnRateLimited(a, b, rateLimit, nil, nil)
}

func CopyConnRateLimited(a, b io.ReadWriteCloser, rateLimit int64, aToBLimiter, bToALimiter *ByteRateLimiter) (aToB, bToA int64) {
	return CopyConnRateLimitedProgress(a, b, rateLimit, aToBLimiter, bToALimiter, nil)
}

func CopyConnRateLimitedProgress(a, b io.ReadWriteCloser, rateLimit int64, aToBLimiter, bToALimiter *ByteRateLimiter, onBytes func(int64)) (aToB, bToA int64) {
	return RelayContext(context.Background(), a, b, rateLimit, aToBLimiter, bToALimiter, onBytes)
}

// RelayContext preserves the reverse direction after a TCP half-close. Errors
// and service shutdown interrupt both I/O and rate-limit waits.
func RelayContext(ctx context.Context, a, b io.ReadWriteCloser, rateLimit int64, aToBLimiter, bToALimiter *ByteRateLimiter, onBytes func(int64)) (aToB, bToA int64) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	closeBoth := sync.OnceFunc(func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	type copyResult struct {
		aToB bool
		n    int64
	}
	done := make(chan copyResult, 2)
	cp := func(directionAToB bool, dst io.WriteCloser, src io.Reader, totalLimiter *ByteRateLimiter) {
		n, err := copyWithRateLimiterProgress(ctx, dst, src, rateLimit, totalLimiter, onBytes)
		if err != nil || CloseWrite(dst) != nil {
			cancel()
		}
		done <- copyResult{aToB: directionAToB, n: n}
	}
	go cp(false, a, b, bToALimiter)
	go cp(true, b, a, aToBLimiter)
	for range 2 {
		result := <-done
		if result.aToB {
			aToB = result.n
		} else {
			bToA = result.n
		}
	}
	return aToB, bToA
}

func copyWithRate(dst io.Writer, src io.Reader, rateLimit int64) (int64, error) {
	return copyWithRateLimiter(dst, src, rateLimit, nil)
}

func copyWithRateLimiter(dst io.Writer, src io.Reader, rateLimit int64, totalLimiter *ByteRateLimiter) (int64, error) {
	return copyWithRateLimiterProgress(context.Background(), dst, src, rateLimit, totalLimiter, nil)
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func copyPooled(dst io.Writer, src io.Reader) (int64, error) {
	if _, ok := src.(io.WriterTo); ok {
		return io.Copy(dst, src)
	}
	if _, ok := dst.(io.ReaderFrom); ok {
		return io.Copy(dst, src)
	}
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

func copyWithRateLimiterProgress(ctx context.Context, dst io.Writer, src io.Reader, rateLimit int64, totalLimiter *ByteRateLimiter, onBytes func(int64)) (int64, error) {
	if rateLimit <= 0 && totalLimiter == nil && onBytes == nil {
		return copyPooled(dst, src)
	}
	w := newTransferWriter(dst, rateLimit, totalLimiter, onBytes)
	w.ctx = ctx
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	return io.CopyBuffer(w, src, *bufPtr)
}

type transferWriter struct {
	ctx          context.Context
	dst          io.Writer
	local, total *ByteRateLimiter
	onBytes      func(int64)
	written      int64
}

func newTransferWriter(dst io.Writer, rate int64, total *ByteRateLimiter, onBytes func(int64)) *transferWriter {
	w := &transferWriter{ctx: context.Background(), dst: dst, total: total, onBytes: onBytes}
	if rate > 0 {
		w.local = NewByteRateLimiter(rate)
	}
	return w
}

func (w *transferWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		size := len(p)
		for _, limiter := range []*ByteRateLimiter{w.local, w.total} {
			if rate := limiter.Rate(); rate > 0 && int64(size) > rate {
				size = int(rate)
			}
		}
		if err := w.local.WaitContext(w.ctx, size); err != nil {
			return written, err
		}
		if err := w.total.WaitContext(w.ctx, size); err != nil {
			return written, err
		}
		n, err := w.dst.Write(p[:size])
		if n < 0 || n > size {
			return written, fmt.Errorf("invalid write count %d", n)
		}
		written += n
		w.written += int64(n)
		if n > 0 && w.onBytes != nil {
			w.onBytes(int64(n))
		}
		if err != nil {
			return written, err
		}
		if n != size {
			return written, io.ErrShortWrite
		}
		p = p[n:]
	}
	return written, nil
}

// CopyRate copies one direction with an optional byte/sec limit.
func CopyRate(dst io.Writer, src io.Reader, rateLimit int64) (int64, error) {
	return copyWithRate(dst, src, rateLimit)
}

func CopyRateLimited(dst io.Writer, src io.Reader, rateLimit int64, totalLimiter *ByteRateLimiter) (int64, error) {
	return copyWithRateLimiter(dst, src, rateLimit, totalLimiter)
}

func CopyRateLimitedProgress(dst io.Writer, src io.Reader, rateLimit int64, totalLimiter *ByteRateLimiter, onBytes func(int64)) (int64, error) {
	return copyWithRateLimiterProgress(context.Background(), dst, src, rateLimit, totalLimiter, onBytes)
}
