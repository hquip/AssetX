package engine

import (
	"context"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

// Engine 定义搜索引擎接口
type Engine interface {
	// Name 引擎名称
	Name() string
	// Search 执行搜索，返回资产列表
	Search(ctx context.Context, query string, opts ...SearchOption) ([]*models.Asset, error)
	// SetKey 设置 API Key
	SetKey(key string)
	// SetKeys 设置多个 API Key，支持轮换
	SetKeys(keys []string)
	// SetProxy 设置代理
	SetProxy(proxy string)
	// SetTimeout 设置超时
	SetTimeout(timeout time.Duration)
}

// SearchOption 搜索选项
type SearchOption func(*SearchConfig)

// SearchConfig 搜索配置
type SearchConfig struct {
	Size      int
	MaxTotal  int
	Timeout   time.Duration
	Proxy     string
	UserAgent string
	Fields    []string // 可选字段（适用于部分引擎）
}

// WithSize 设置每页大小
func WithSize(size int) SearchOption {
	return func(c *SearchConfig) {
		c.Size = size
	}
}

// WithMaxTotal 设置最大总数
func WithMaxTotal(maxTotal int) SearchOption {
	return func(c *SearchConfig) {
		c.MaxTotal = maxTotal
	}
}

// WithTimeout 设置超时
func WithTimeout(timeout time.Duration) SearchOption {
	return func(c *SearchConfig) {
		c.Timeout = timeout
	}
}

// WithProxy 设置代理
func WithProxy(proxy string) SearchOption {
	return func(c *SearchConfig) {
		c.Proxy = proxy
	}
}

// WithUserAgent 设置 UA
func WithUserAgent(ua string) SearchOption {
	return func(c *SearchConfig) {
		c.UserAgent = ua
	}
}

// WithFields 设置字段
func WithFields(fields ...string) SearchOption {
	return func(c *SearchConfig) {
		c.Fields = fields
	}
}

// BaseEngine 基础引擎实现
type BaseEngine struct {
	name string
	// mu 保护 keys/keyIdx/exhausted，使多 key 轮换在并发调用下安全。
	mu     sync.Mutex
	keys   []string
	keyIdx int
	// exhausted 与 keys 等长，标记某个 key 在本进程内是否已额度耗尽（不再轮回）。
	exhausted []bool
	timeout   time.Duration
	proxy     string
	userAgent string
	// 分块并行 + 断点续传配置（供 ChunkedSearch 使用，默认见 NewBaseEngine）。
	concurrency int    // 并行 worker 数（默认 6，适中并发，平衡速度与平台风控）
	stateDir    string // 断点续传 state 目录（空=禁用持久化）
	resume      bool   // 是否启用断点续传
}

// NewBaseEngine 创建基础引擎
func NewBaseEngine(name string) *BaseEngine {
	return &BaseEngine{
		name:        name,
		timeout:     30 * time.Second,
		userAgent:   "Mozilla/5.0 (compatible; ENScan/1.0)",
		concurrency: 6,                 // 适中并发（多 key 同时拉，平衡速度与风控）
		stateDir:    "data/recon_state", // 断点续传 state 默认目录
		resume:      true,
	}
}

// Name 返回引擎名称
func (e *BaseEngine) Name() string {
	return e.name
}

// SetKey 设置单个 Key
func (e *BaseEngine) SetKey(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.keys = []string{key}
	e.exhausted = make([]bool, len(e.keys))
	e.keyIdx = 0
}

// SetKeys 设置多个 Key
func (e *BaseEngine) SetKeys(keys []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	clean := make([]string, 0, len(keys))
	for _, k := range keys {
		if k != "" {
			clean = append(clean, k)
		}
	}
	e.keys = clean
	e.exhausted = make([]bool, len(clean))
	e.keyIdx = 0
}

// SetProxy 设置代理
func (e *BaseEngine) SetProxy(proxy string) {
	e.proxy = proxy
}

// SetTimeout 设置超时
func (e *BaseEngine) SetTimeout(timeout time.Duration) {
	e.timeout = timeout
}

// rotateKey 轮换 Key
func (e *BaseEngine) rotateKey() {
	if len(e.keys) > 1 {
		e.keyIdx = (e.keyIdx + 1) % len(e.keys)
	}
}

// currentKey 当前 Key
func (e *BaseEngine) currentKey() string {
	if len(e.keys) == 0 {
		return ""
	}
	return e.keys[e.keyIdx]
}

// 公开访问器（供子引擎包跨包使用）

// Timeout 返回超时
func (e *BaseEngine) Timeout() time.Duration { return e.timeout }

// Proxy 返回代理
func (e *BaseEngine) Proxy() string { return e.proxy }

// UserAgent 返回 UA
func (e *BaseEngine) UserAgent() string { return e.userAgent }

// SetUserAgent 设置 UA
func (e *BaseEngine) SetUserAgent(ua string) { e.userAgent = ua }

// Keys 返回所有 Key（slice header 拷贝，调用方仅用于读取长度/遍历）。
func (e *BaseEngine) Keys() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.keys
}

// CurrentKey 返回当前 Key。
func (e *BaseEngine) CurrentKey() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.currentKey()
}

// RotateKey 环形轮换到下一个 Key（不感知耗尽标记，供 HTTP 层重试使用）。
func (e *BaseEngine) RotateKey() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rotateKey()
}

// KeyCount 返回已配置的 Key 数量。
func (e *BaseEngine) KeyCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.keys)
}

// MarkCurrentKeyExhausted 标记当前 Key 额度已耗尽，本进程内不再轮回使用。
// 用于业务层 key 接力：额度/积分不足往往返回 HTTP 200 + 业务错误码，
// 不会触发 HTTP 层的 RotateKey，必须由引擎显式标记并切换。
func (e *BaseEngine) MarkCurrentKeyExhausted() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.keyIdx >= 0 && e.keyIdx < len(e.exhausted) {
		e.exhausted[e.keyIdx] = true
	}
}

// SwitchToNextUsableKey 切换到下一个"未耗尽"的 Key。
// 成功切换返回 true（keyIdx 已更新到可用 key）；所有 key 都耗尽时返回 false。
// 与 RotateKey 的区别：它跳过已被 MarkCurrentKeyExhausted 标记的 key，
// 因此不会在全部耗尽后无限轮回。
func (e *BaseEngine) SwitchToNextUsableKey() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := len(e.keys)
	if n == 0 {
		return false
	}
	for i := 1; i <= n; i++ {
		idx := (e.keyIdx + i) % n
		if idx < len(e.exhausted) && !e.exhausted[idx] {
			e.keyIdx = idx
			return true
		}
	}
	return false
}

// HasUsableKey 是否仍有未耗尽的 Key（含当前）。
func (e *BaseEngine) HasUsableKey() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ex := range e.exhausted {
		if !ex {
			return true
		}
	}
	return false
}

// Concurrency 返回分块并行的 worker 数（<=0 视为 1）。
func (e *BaseEngine) Concurrency() int {
	if e.concurrency <= 0 {
		return 1
	}
	return e.concurrency
}

// SetConcurrency 设置分块并行的 worker 数。
func (e *BaseEngine) SetConcurrency(n int) { e.concurrency = n }

// StateDir 返回断点续传 state 目录（空=禁用）。
func (e *BaseEngine) StateDir() string { return e.stateDir }

// SetStateDir 设置断点续传 state 目录。
func (e *BaseEngine) SetStateDir(dir string) { e.stateDir = dir }

// Resume 是否启用断点续传。
func (e *BaseEngine) Resume() bool { return e.resume }

// SetResume 开关断点续传。
func (e *BaseEngine) SetResume(b bool) { e.resume = b }
