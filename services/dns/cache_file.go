package dns

import (
	"bytes"
	"cmp"
	"context"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"goproxy/utils"
)

// These fields and the map's string keys are the go-cache SaveFile format
// used by v15.2. DNS packets use the built-in gob []byte interface type.
type diskItem struct {
	Object     any
	Expiration int64
}

func readCacheFile(path string) (map[string]diskItem, error) {
	items := make(map[string]diskItem)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return items, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("DNS cache path must be a regular file")
	}
	data, err := utils.ReadFileLimit(path, 24<<20)
	if err != nil {
		return nil, err
	}
	reader := bytes.NewReader(data)
	if err := gob.NewDecoder(reader).Decode(&items); err != nil {
		return nil, fmt.Errorf("decode DNS cache: %w", err)
	}
	if reader.Len() != 0 {
		return nil, errors.New("unexpected trailing DNS cache data")
	}
	now := time.Now().UnixNano()
	for key, item := range items {
		digest, err := hex.DecodeString(key)
		packet, ok := item.Object.([]byte)
		if err != nil || len(digest) != 16 || !ok || len(packet) < 12 {
			return nil, errors.New("unrecognized DNS cache entry")
		}
		if item.Expiration <= now || len(packet) > maxCachedPacket {
			delete(items, key)
		}
	}
	return items, nil
}

func (s *Service) loadCache() error {
	items, err := readCacheFile(s.cfg.CacheFile)
	if err != nil {
		return err
	}
	for digest, item := range items {
		packet := item.Object.([]byte)
		msg, ok := cacheableResponse(packet)
		if !ok {
			continue
		}
		key := queryKey{question: msg.Question[0]}
		key.question.Name = strings.ToLower(key.question.Name)
		_, _ = hex.Decode(key.digest[:], []byte(digest)) // validated in readCacheFile
		entry := newCachedReply(msg, packet, s.cfg.CacheTTL)
		entry.expires = time.Unix(0, item.Expiration)
		entry.saved = entry.expires
		s.cache.Add(key, entry)
	}
	return nil
}

type cacheCheckpoint struct {
	entry   *cachedReply
	expires time.Time
	saved   time.Time
}

func (s *Service) saveCache() {
	pending := make(map[string]cacheCheckpoint)
	now := time.Now()
	for _, key := range s.cache.Keys() {
		entry, ok := s.cache.Peek(key)
		if !ok {
			continue
		}
		entry.mu.Lock()
		if now.Before(entry.expires) && !entry.saved.Equal(entry.expires) {
			pending[hex.EncodeToString(key.digest[:])] = cacheCheckpoint{entry, entry.expires, entry.saved}
		}
		entry.mu.Unlock()
	}
	if len(pending) == 0 {
		return
	}
	if err := mergeCacheFile(s.cfg.CacheFile, pending); err != nil {
		utils.Warn("DNS cache save: %v", err)
		return
	}
	for _, checkpoint := range pending {
		checkpoint.entry.mu.Lock()
		checkpoint.entry.saved = checkpoint.expires
		checkpoint.entry.mu.Unlock()
	}
}

func mergeCacheFile(path string, pending map[string]cacheCheckpoint) error {
	// Different listeners can use the same cache.dat. Merge only fresh
	// changes while holding the cross-process lock, then replace atomically.
	lock := flock.New(path+".lock", flock.SetPermissions(0o600))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	locked, err := lock.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil {
		return err
	}
	if !locked {
		return errors.New("DNS cache file is busy")
	}
	defer lock.Close()
	items, err := readCacheFile(path)
	if err != nil {
		return err
	}
	now := time.Now()
	for key, checkpoint := range pending {
		if !now.Before(checkpoint.expires) {
			continue
		}
		packet := checkpoint.entry.packet
		expiration := checkpoint.expires.UnixNano()
		if other, ok := items[key]; ok && !checkpoint.saved.IsZero() {
			// A hit can extend this answer, but cannot replace a different
			// answer another process fetched or undo its concurrent renewal.
			if !bytes.Equal(other.Object.([]byte)[2:], packet[2:]) ||
				(other.Expiration != checkpoint.saved.UnixNano() && other.Expiration > expiration) {
				continue
			}
		}
		items[key] = diskItem{Object: packet, Expiration: expiration}
	}
	if excess := len(items) - maxCacheEntries; excess > 0 {
		keys := make([]string, 0, len(items))
		for key := range items {
			keys = append(keys, key)
		}
		slices.SortFunc(keys, func(a, b string) int {
			return cmp.Or(cmp.Compare(items[a].Expiration, items[b].Expiration), cmp.Compare(a, b))
		})
		for _, key := range keys[:excess] {
			delete(items, key)
		}
	}
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = gob.NewEncoder(file).Encode(items)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
