package udp

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"goproxy/utils"
)

const (
	SourceAddressLimit = 1024
	flowIdleTimeout    = 2 * time.Minute
)

var udpPacketBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// Flow owns a connected datagram peer (native UDP or a framed stream).
// Reply delivers a complete datagram to this flow's original source.
type Flow struct {
	Peer        net.Conn
	Reply       func([]byte) error
	Upload      *utils.ByteRateLimiter
	Download    *utils.ByteRateLimiter
	Total       *utils.ByteRateLimiter
	AddBytes    func(int64)
	Finish      func(int64)
	IdleTimeout time.Duration
}

// ServeFlows dispatches packets in arrival order per source. A blocked dial,
// limiter or receiver affects only that source. The caller owns the input
// socket and must interrupt read when its context is canceled. On a clean
// stream EOF, allow queued writes and UDP replies until replyWindow expires.
func ServeFlows[K comparable](ctx context.Context, replyWindow time.Duration, read func() (K, []byte, error), open func(context.Context, K) (*Flow, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	var mu sync.Mutex
	flows := make(map[K]chan []byte)
	// Across all source queues at most 256 complete datagrams are buffered.
	slots := make(chan struct{}, 256)
	for ctx.Err() == nil {
		key, packet, err := read()
		if err != nil {
			if err == io.EOF && replyWindow > 0 && ctx.Err() == nil {
				// UDP has no end-of-reply marker or request/reply cardinality.
				// The deadline applies to all sources together, even busy ones.
				timer := time.AfterFunc(replyWindow, cancel)
				workers.Wait()
				timer.Stop()
			}
			return err
		}
		mu.Lock()
		queue := flows[key]
		if queue == nil && len(flows) >= 1024 || queue != nil && len(queue) == cap(queue) {
			mu.Unlock()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			mu.Unlock()
			continue
		}
		if queue == nil {
			queue = make(chan []byte, 16)
			flows[key] = queue
			workers.Add(1)
			go func() {
				defer workers.Done()
				flow, err := open(ctx, key)
				var total int64
				if err == nil {
					total = flow.forward(ctx, queue, slots)
				} else if ctx.Err() == nil {
					utils.Warn("UDP forward: %v", err)
				}
				mu.Lock()
				delete(flows, key)
				close(queue)
				mu.Unlock()
				for range queue {
					<-slots
				}
				if flow != nil && flow.Finish != nil {
					flow.Finish(total)
				}
			}()
		}
		queue <- bytes.Clone(packet)
		mu.Unlock()
	}
	return ctx.Err()
}

func (f *Flow) forward(ctx context.Context, packets <-chan []byte, slots <-chan struct{}) int64 {
	ctx, cancel := context.WithCancel(ctx)
	closePeer := sync.OnceFunc(func() { _ = f.Peer.Close() })
	stop := context.AfterFunc(ctx, closePeer)
	defer stop()
	idleTimeout := f.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = flowIdleTimeout
	}
	// While an upload is queued for bandwidth, the peer may have no request
	// to answer. Only start the idle interval after that datagram is sent.
	var sending sync.Mutex
	refresh := func() { _ = f.Peer.SetReadDeadline(time.Now().Add(idleTimeout)) }
	refresh()
	send := func(packet []byte) bool {
		sending.Lock()
		defer sending.Unlock()
		_ = f.Peer.SetReadDeadline(time.Time{})
		size := len(packet)
		if f.Upload.WaitContext(ctx, size) != nil || f.Total.WaitContext(ctx, size) != nil {
			return false
		}
		_ = f.Peer.SetWriteDeadline(time.Now().Add(idleTimeout))
		if n, err := f.Peer.Write(packet); err != nil || n != size {
			return false
		}
		refresh()
		return true
	}
	down := make(chan int64, 1)
	go func() {
		var delivered int64
		defer func() {
			cancel()
			down <- delivered
		}()
		bufPtr := udpPacketBufPool.Get().(*[]byte)
		defer udpPacketBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			n, err := f.Peer.Read(buf)
			if err != nil || f.Download.WaitContext(ctx, n) != nil || f.Total.WaitContext(ctx, n) != nil {
				return
			}
			if err := f.Reply(buf[:n]); err != nil {
				return
			}
			delivered += int64(n)
			f.AddBytes(int64(n))
			if sending.TryLock() {
				refresh()
				sending.Unlock()
			}
		}
	}()
	var up int64
upload:
	for {
		select {
		case <-ctx.Done():
			break upload
		case packet := <-packets:
			<-slots
			size := len(packet)
			if !send(packet) {
				break upload
			}
			up += int64(size)
			f.AddBytes(int64(size))
		}
	}
	cancel()
	closePeer()
	return up + <-down
}
