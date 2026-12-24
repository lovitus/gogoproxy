package socksudp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"goproxy/utils"
)

const (
	defaultAssocCacheTTL = 2 * time.Minute
	maxAssocPerKey       = 4
	maxAssocTotal        = 512
)

// ValidateUDPKeyRule validates the --udp-key-rule flag value.
func ValidateUDPKeyRule(rule string) error {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "", "src", "src-local":
		return nil
	default:
		return fmt.Errorf("udp-key-rule must be one of src, src-local, got %q", rule)
	}
}

// FormatUDPFlowKey formats the client flow portion of a UDP association cache key.
func FormatUDPFlowKey(rule, clientAddr, listenerAddr string) string {
	if strings.EqualFold(strings.TrimSpace(rule), "src-local") {
		return clientAddr + "|" + listenerAddr
	}
	return clientAddr
}

// FormatAssociationCacheKey builds an opaque, collision-resistant cache key
// covering the full upstream transport, TLS, credential, egress source, and
// client flow identity so pooled associations are never shared across
// different upstream credentials or transport modes.
func FormatAssociationCacheKey(ep utils.UpstreamEndpoint, fallbackTransport, user, pass, source, rule, clientAddr, listenerAddr string) string {
	h := sha256.New()
	writeField := func(v string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(v)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(v))
	}
	writeBytes := func(v []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(v)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(v)
	}
	writeBool := func(v bool) {
		if v {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	writeField(ep.Proto)
	writeField(ep.TransportType(fallbackTransport))
	writeField(ep.Addr)
	writeField(ep.WSAddr)
	writeBool(ep.TLS)
	writeBool(ep.TLSSingle)
	writeBool(ep.TLSModeSet)
	writeBytes(ep.CertBytes)
	writeBytes(ep.KeyBytes)
	writeBytes(ep.CABytes)
	writeField(ep.RawQuery.Encode())
	writeField(user)
	writeField(pass)
	writeField(source)
	writeField(FormatUDPFlowKey(rule, clientAddr, listenerAddr))
	return hex.EncodeToString(h.Sum(nil))
}

type cachedAssociation struct {
	key      string
	assoc    *Association
	lastUsed time.Time
}

// AssociationCache maintains a bounded, thread-safe pool of idle upstream
// SOCKS5 UDP associations keyed by upstream/client flow.
type AssociationCache struct {
	mu      sync.Mutex
	idleTTL time.Duration
	buckets map[string][]*cachedAssociation
	total   int
	closed  bool
}

// NewAssociationCache creates an idle pool for upstream UDP associations.
func NewAssociationCache(idleTTL time.Duration) *AssociationCache {
	if idleTTL <= 0 {
		idleTTL = defaultAssocCacheTTL
	}
	return &AssociationCache{
		idleTTL: idleTTL,
		buckets: make(map[string][]*cachedAssociation),
	}
}

// Acquire returns the newest non-expired, alive association for key, closing
// and discarding any stale entries encountered along the way.
func (c *AssociationCache) Acquire(key string) *Association {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	bucket := c.buckets[key]
	if len(bucket) == 0 {
		c.mu.Unlock()
		return nil
	}
	now := time.Now()
	var found *Association
	var stale []*Association
	for len(bucket) > 0 {
		entry := bucket[len(bucket)-1]
		bucket[len(bucket)-1] = nil
		bucket = bucket[:len(bucket)-1]
		c.total--
		if entry == nil || entry.assoc == nil {
			continue
		}
		if !entry.assoc.Alive() || now.Sub(entry.lastUsed) > c.idleTTL {
			stale = append(stale, entry.assoc)
			continue
		}
		found = entry.assoc
		break
	}
	if len(bucket) == 0 {
		delete(c.buckets, key)
	} else {
		c.buckets[key] = bucket
	}
	c.mu.Unlock()
	for _, a := range stale {
		_ = a.Close()
	}
	return found
}

// Release returns a reusable association to the cache, or closes it if the
// cache is closed, the association is no longer alive, or the key bucket is full.
func (c *AssociationCache) Release(key string, a *Association) {
	if a == nil {
		return
	}
	if c == nil {
		_ = a.Close()
		return
	}
	c.mu.Lock()
	if c.closed || !a.Alive() {
		c.mu.Unlock()
		_ = a.Close()
		return
	}
	now := time.Now()
	var toClose []*Association
	bucket := c.buckets[key]
	if len(bucket) > 0 {
		kept := bucket[:0]
		for _, entry := range bucket {
			if entry == nil || entry.assoc == nil || !entry.assoc.Alive() || now.Sub(entry.lastUsed) > c.idleTTL {
				c.total--
				if entry != nil && entry.assoc != nil {
					toClose = append(toClose, entry.assoc)
				}
				continue
			}
			kept = append(kept, entry)
		}
		for i := len(kept); i < len(bucket); i++ {
			bucket[i] = nil
		}
		bucket = kept
		if len(bucket) == 0 {
			delete(c.buckets, key)
		} else {
			c.buckets[key] = bucket
		}
	}
	if len(bucket) >= maxAssocPerKey {
		c.mu.Unlock()
		for _, dead := range toClose {
			_ = dead.Close()
		}
		_ = a.Close()
		return
	}
	if c.total >= maxAssocTotal {
		var oldestKey string
		var oldestTime time.Time
		for k, b := range c.buckets {
			if len(b) == 0 {
				delete(c.buckets, k)
				continue
			}
			if oldestKey == "" || b[0].lastUsed.Before(oldestTime) {
				oldestKey = k
				oldestTime = b[0].lastUsed
			}
		}
		if oldestKey != "" {
			b := c.buckets[oldestKey]
			evicted := b[0]
			copy(b, b[1:])
			b[len(b)-1] = nil
			b = b[:len(b)-1]
			c.total--
			if len(b) == 0 {
				delete(c.buckets, oldestKey)
			} else {
				c.buckets[oldestKey] = b
			}
			if evicted != nil && evicted.assoc != nil {
				toClose = append(toClose, evicted.assoc)
			}
		}
	}
	c.buckets[key] = append(c.buckets[key], &cachedAssociation{
		key:      key,
		assoc:    a,
		lastUsed: now,
	})
	c.total++
	c.mu.Unlock()
	for _, dead := range toClose {
		_ = dead.Close()
	}
}

// Close marks the cache closed and closes every pooled association.
func (c *AssociationCache) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	buckets := c.buckets
	c.buckets = nil
	c.total = 0
	c.mu.Unlock()
	var errs []error
	for _, bucket := range buckets {
		for _, entry := range bucket {
			if entry != nil && entry.assoc != nil {
				if err := entry.assoc.Close(); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	return errors.Join(errs...)
}
