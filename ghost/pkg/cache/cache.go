package cache

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

// Cache 缓存接口
type Cache interface {
	Get(ctx context.Context, key string) ([]*models.Asset, error)
	Set(ctx context.Context, key string, assets []*models.Asset, ttl time.Duration) error
	Delete(ctx context.Context, key string) error
}

// MemoryCache 内存缓存，带定期 GC 和容量上限。
type MemoryCache struct {
	store   map[string]*entry
	mu      sync.RWMutex
	maxSize int // <=0 不限
	stopGC  chan struct{}
}

type entry struct {
	Assets []*models.Asset `json:"assets"`
	Expire time.Time       `json:"expire"`
}

// NewMemoryCache 创建内存缓存（maxSize<=0 表示不限容量）。
// 启动后台 goroutine 每 60s 清理过期条目。
func NewMemoryCache(maxSize ...int) *MemoryCache {
	max := 0
	if len(maxSize) > 0 {
		max = maxSize[0]
	}
	c := &MemoryCache{
		store:   make(map[string]*entry),
		maxSize: max,
		stopGC:  make(chan struct{}),
	}
	go c.gcLoop()
	return c
}

// gcLoop 定期清理过期条目，避免内存无限增长。
func (c *MemoryCache) gcLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.evictExpired()
		case <-c.stopGC:
			return
		}
	}
}

// evictExpired 清理所有过期条目。
func (c *MemoryCache) evictExpired() {
	now := time.Now()
	c.mu.Lock()
	for k, e := range c.store {
		if now.After(e.Expire) {
			delete(c.store, k)
		}
	}
	c.mu.Unlock()
}

// Close 停止 GC goroutine。
func (c *MemoryCache) Close() {
	close(c.stopGC)
}

// Get 获取缓存
func (c *MemoryCache) Get(ctx context.Context, key string) ([]*models.Asset, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.store[key]
	if !ok || time.Now().After(e.Expire) {
		return nil, fmt.Errorf("not found")
	}
	return e.Assets, nil
}

// Set 设置缓存。当超出 maxSize 时淘汰最早过期的条目。
func (c *MemoryCache) Set(ctx context.Context, key string, assets []*models.Asset, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.store[key] = &entry{
		Assets: assets,
		Expire: time.Now().Add(ttl),
	}
	// 超容量时淘汰最早过期的条目
	if c.maxSize > 0 && len(c.store) > c.maxSize {
		var oldestKey string
		var oldestTime time.Time
		for k, e := range c.store {
			if oldestKey == "" || e.Expire.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.Expire
			}
		}
		if oldestKey != "" {
			delete(c.store, oldestKey)
		}
	}
	return nil
}

// Delete 删除缓存
func (c *MemoryCache) Delete(ctx context.Context, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.store, key)
	return nil
}

// FileCache 本地文件缓存
type FileCache struct {
	dir string
}

// NewFileCache 创建文件缓存
func NewFileCache(dir string) *FileCache {
	return &FileCache{dir: dir}
}

// cachePath 生成缓存文件路径
func (c *FileCache) cachePath(key string) string {
	h := md5.Sum([]byte(key))
	return filepath.Join(c.dir, hex.EncodeToString(h[:])+".json")
}

// Get 获取缓存
func (c *FileCache) Get(ctx context.Context, key string) ([]*models.Asset, error) {
	path := c.cachePath(key)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("not found")
	}
	var e entry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("corrupt cache")
	}
	if time.Now().After(e.Expire) {
		os.Remove(path)
		return nil, fmt.Errorf("expired")
	}
	return e.Assets, nil
}

// Set 设置缓存
func (c *FileCache) Set(ctx context.Context, key string, assets []*models.Asset, ttl time.Duration) error {
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return err
	}
	e := entry{
		Assets: assets,
		Expire: time.Now().Add(ttl),
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return os.WriteFile(c.cachePath(key), data, 0600)
}

// Delete 删除缓存
func (c *FileCache) Delete(ctx context.Context, key string) error {
	path := c.cachePath(key)
	return os.Remove(path)
}

// CacheKey 生成缓存键
func CacheKey(source, target string) string {
	return fmt.Sprintf("%s:%s", source, target)
}
