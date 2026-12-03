// Package geoip provides GeoIP-based routing decisions using MaxMind MMDB files.
//
// Usage:
//
//	r, err := geoip.New("GeoLite2-Country.mmdb")
//	if err != nil { ... }
//	country, err := r.LookupCountry("1.2.3.4")
//	if country == "CN" { ... }
package geoip

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// Reader wraps a MaxMind MMDB database.
type Reader struct {
	mu sync.RWMutex
	db *maxminddb.Reader
}

// New opens a MaxMind MMDB file (e.g. GeoLite2-Country.mmdb).
func New(path string) (*Reader, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip open %q: %w", path, err)
	}
	return &Reader{db: db}, nil
}

// Close releases the MMDB file handle.
func (r *Reader) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.db == nil {
		return nil
	}
	err := r.db.Close()
	r.db = nil
	return err
}

// LookupCountry returns the ISO 3166-1 alpha-2 country code for an IP address string.
// Returns "" if the address is unresolvable or not found in the database.
func (r *Reader) LookupCountry(addr string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return r.LookupCountryContext(ctx, addr)
}

// LookupCountryContext performs hostname resolution with caller-controlled
// cancellation before querying the local database.
func (r *Reader) LookupCountryContext(ctx context.Context, addr string) (string, error) {
	if r == nil {
		return "", fmt.Errorf("nil geoip reader")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	parseHost := host
	if zone := strings.LastIndexByte(parseHost, '%'); zone >= 0 {
		parseHost = parseHost[:zone]
	}
	ip := net.ParseIP(parseHost)
	if ip == nil {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, strings.TrimSuffix(host, "."))
		if err != nil || len(ips) == 0 {
			return "", nil
		}
		ip = ips[0].IP
	}
	if ip == nil {
		return "", nil
	}

	var record struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.db == nil {
		return "", fmt.Errorf("geoip reader is closed")
	}
	if err := r.db.Lookup(ip, &record); err != nil {
		return "", fmt.Errorf("geoip lookup: %w", err)
	}
	return record.Country.ISOCode, nil
}
