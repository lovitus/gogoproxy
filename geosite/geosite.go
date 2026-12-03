// Package geosite provides GeoSite-based routing decisions using v2fly domain list files.
//
// File format: one entry per line, any of:
//   - plain domain: "example.com"
//   - keyword:      "keyword:google"
//   - regexp:       "regexp:^.*\.google\.com$"
//   - full:         "full:www.example.com"
//
// Lines starting with '#' are comments.
package geosite

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"

	"goproxy/utils"
)

const (
	maxGeoSiteFileSize = 32 << 20
	maxGeoSiteLineSize = 1 << 20
)

// Entry represents one GeoSite rule.
type Entry struct {
	kind    string // "domain", "keyword", "regexp", "full"
	value   string
	re      *regexp.Regexp
}

// List holds a compiled set of GeoSite rules.
type List struct {
	mu      sync.RWMutex
	entries []Entry
}

// New loads a GeoSite rule file into a List.
func New(path string) (*List, error) {
	l := &List{}
	data, err := utils.ReadFileLimit(path, maxGeoSiteFileSize)
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), maxGeoSiteLineSize)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		e, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("geosite %s:%d: %w", path, lineNo, err)
		}
		l.entries = append(l.entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("geosite %s: %w", path, err)
	}
	return l, nil
}

func parseLine(line string) (Entry, error) {
	switch {
	case strings.HasPrefix(line, "keyword:"):
		value := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "keyword:")))
		if value == "" {
			return Entry{}, fmt.Errorf("empty keyword rule")
		}
		return Entry{kind: "keyword", value: value}, nil
	case strings.HasPrefix(line, "regexp:"):
		pattern := strings.TrimPrefix(line, "regexp:")
		if pattern == "" {
			return Entry{}, fmt.Errorf("empty regexp rule")
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return Entry{}, fmt.Errorf("invalid regexp: %w", err)
		}
		return Entry{kind: "regexp", value: pattern, re: re}, nil
	case strings.HasPrefix(line, "full:"):
		value := normalizeHost(strings.TrimPrefix(line, "full:"))
		if value == "" {
			return Entry{}, fmt.Errorf("empty full rule")
		}
		return Entry{kind: "full", value: value}, nil
	default:
		value := normalizeHost(strings.TrimPrefix(line, "domain:"))
		if value == "" {
			return Entry{}, fmt.Errorf("empty domain rule")
		}
		return Entry{kind: "domain", value: value}, nil
	}
}

// Match returns true if host matches any rule in the list.
func (l *List) Match(host string) bool {
	if l == nil {
		return false
	}
	// Strip port if present.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = normalizeHost(host)

	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, e := range l.entries {
		switch e.kind {
		case "domain":
			if host == e.value || strings.HasSuffix(host, "."+e.value) {
				return true
			}
		case "full":
			if host == e.value {
				return true
			}
		case "keyword":
			if strings.Contains(host, e.value) {
				return true
			}
		case "regexp":
			if e.re != nil && e.re.MatchString(host) {
				return true
			}
		}
	}
	return false
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]"))), ".")
}
