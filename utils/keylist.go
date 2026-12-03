package utils

import (
	"fmt"
	"os"
	"strings"
)

const (
	maxKeyListFileSize = 16 << 20
	maxKeySetEntries   = 65536
	maxKeyLength       = 4096
)

func ParseKeySet(sources []string) (map[string]struct{}, error) {
	// nil is unrestricted. A supplied but empty list allows no keys.
	if len(sources) == 0 {
		return nil, nil
	}
	out := make(map[string]struct{})
	for _, source := range sources {
		source = strings.TrimSpace(source)
		if source == "" {
			continue
		}
		switch {
		case strings.HasPrefix(source, "file://"):
			data, _, err := readKeyListFile(strings.TrimPrefix(source, "file://"), true)
			if err != nil {
				return nil, err
			}
			if err := addKeyListContent(out, string(data)); err != nil {
				return nil, err
			}
		case strings.HasPrefix(source, "str://"):
			if err := addKeys(out, strings.TrimPrefix(source, "str://")); err != nil {
				return nil, err
			}
		case strings.HasPrefix(source, "base64://"):
			data, _, err := DecodeBase64Value(source)
			if err != nil {
				return nil, err
			}
			if err := addKeyListContent(out, string(data)); err != nil {
				return nil, err
			}
		case strings.Contains(source, ","):
			if err := addKeys(out, source); err != nil {
				return nil, err
			}
		default:
			if data, ok, err := readKeyListFile(source, strings.ContainsAny(source, `/\.`)); err != nil {
				return nil, err
			} else if ok {
				if err := addKeyListContent(out, string(data)); err != nil {
					return nil, err
				}
			} else {
				if err := addKeys(out, source); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

func readKeyListFile(path string, required bool) ([]byte, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat key list %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("key list %s is not a regular file", path)
	}
	data, err := ReadFileLimit(path, maxKeyListFileSize)
	if err != nil {
		return nil, true, fmt.Errorf("read key list %s: %w", path, err)
	}
	return data, true, nil
}

func addKeyListContent(out map[string]struct{}, content string) error {
	for _, line := range strings.Split(content, "\n") {
		if before, _, ok := strings.Cut(line, "#"); ok {
			line = before
		}
		if err := addKeys(out, line); err != nil {
			return err
		}
	}
	return nil
}

func addKeys(out map[string]struct{}, raw string) error {
	for _, key := range strings.Split(raw, ",") {
		key = strings.TrimSpace(key)
		if key != "" {
			if len(key) > maxKeyLength {
				return fmt.Errorf("key exceeds %d bytes", maxKeyLength)
			}
			if _, exists := out[key]; !exists && len(out) >= maxKeySetEntries {
				return fmt.Errorf("key set exceeds %d entries", maxKeySetEntries)
			}
			out[key] = struct{}{}
		}
	}
	return nil
}
