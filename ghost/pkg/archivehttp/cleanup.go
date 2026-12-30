package archivehttp

import (
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

var cacheFileName = regexp.MustCompile(`^[a-f0-9]{64}\.json$`)
var pruneMu sync.Mutex
var pruneAt = map[string]time.Time{}

func (c *Client) pruneExpired() {
	if c.CacheDir == "" || c.TTL <= 0 {
		return
	}
	pruneMu.Lock()
	if time.Since(pruneAt[c.CacheDir]) < 30*time.Minute {
		pruneMu.Unlock()
		return
	}
	pruneAt[c.CacheDir] = time.Now()
	pruneMu.Unlock()
	entries, err := os.ReadDir(c.CacheDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !cacheFileName.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err == nil && time.Since(info.ModTime()) > c.TTL {
			os.Remove(filepath.Join(c.CacheDir, entry.Name()))
		}
	}
}
