package engine

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

// PageResult 单页拉取结果，由各引擎的 fetchPage 返回给 ChunkedSearch。
type PageResult struct {
	Assets   []*models.Asset
	Total    int   // 该查询命中的总条数（用于切块）；HasTotal=false 时忽略
	HasTotal bool  // 是否成功取到 total
	Quota    bool  // true=额度/积分耗尽类错误，应切 key 续拉
	Err      error // 非额度的致命错误（解析失败/网络等）
}

// PageFetcher 拉取第 page 页（1-based）、每页 size 条，使用指定 key。
// 实现方只负责发请求 + 解析，不关心分页调度 / key 轮换 / 去重 / 续传。
type PageFetcher func(ctx context.Context, query string, page, size int, key string) PageResult

// ChunkedConfig 分块采集配置。
type ChunkedConfig struct {
	Size        int           // 每页条数
	MaxTotal    int           // Positive values bound results; zero is unlimited.
	Concurrency int           // 并行 worker 数；<=1 退化为串行
	StateDir    string        // 断点续传 state 目录；空=不持久化
	Resume      bool          // 是否启用断点续传
	PageGap     time.Duration // 每个 worker 翻页间隔（限速）；<=0 用默认 1s
	EngineName  string        // 用于 state 文件命名
}

// ChunkedSearch 统一的分块采集协调器：
//   - 先用一个可用 key 拉首页取 total，按页切块；
//   - 以 keyPool 驱动 Concurrency 个 worker 并行拉取，每个 worker 独占一个 key，
//     额度耗尽则把该 key 移出池并换下一个（串行接力的并行版）；
//   - 每完成一页按 Asset.Key() 全局去重并把进度+资产落盘（断点续传）；
//   - 全部 key 耗尽 / 队列拉空 / 达到 MaxTotal 即结束，始终返回已采集的。
//
// 当 total 取不到时退化为单 worker 串行翻页（仍带 key 接力 + 去重 + 续传）。
func ChunkedSearch(ctx context.Context, query string, keys []string, fetch PageFetcher, cfg ChunkedConfig) ([]*models.Asset, error) {
	if cfg.Size <= 0 {
		cfg.Size = 100
	}
	if cfg.MaxTotal < 0 {
		cfg.MaxTotal = 0
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 1
	}
	if cfg.PageGap <= 0 {
		cfg.PageGap = time.Second
	}
	if len(keys) == 0 {
		keys = []string{""} // 个别引擎匿名可用
	}

	var (
		mu        sync.Mutex
		assets    []*models.Asset
		seen      = make(map[string]bool)
		donePages = make(map[int]bool)
		lastSave  time.Time
	)

	total := 0
	hasTotal := false

	// 断点续传：加载已有 state（query 必须匹配）。
	var statePath string
	if cfg.Resume && cfg.StateDir != "" {
		statePath = stateFilePath(cfg.StateDir, cfg.EngineName, query)
		if st, ok := loadChunkState(statePath); ok && st.Query == query {
			for _, a := range st.Assets {
				k := a.Key()
				if k != "" {
					if seen[k] {
						continue
					}
					seen[k] = true
				}
				assets = append(assets, a)
			}
			if st.DonePages != nil {
				donePages = st.DonePages
			}
			if st.Total > 0 {
				total = st.Total
				hasTotal = true
			}
			if st.Finished {
				return capAssets(assets, cfg.MaxTotal), nil
			}
		}
	}

	saveLocked := func(finished bool) {
		if statePath == "" {
			return
		}
		// 节流：非结束时距上次落盘 <2s 不写，避免大任务频繁全量序列化。
		if !finished && time.Since(lastSave) < 2*time.Second {
			return
		}
		_ = saveChunkState(statePath, &chunkState{
			Engine:    cfg.EngineName,
			Query:     query,
			Total:     total,
			Size:      cfg.Size,
			DonePages: donePages,
			Assets:    assets,
			Finished:  finished,
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		})
		lastSave = time.Now()
	}

	// collect 收一页结果：加锁去重 append + 标记 done + 落盘。
	collect := func(page int, items []*models.Asset) {
		mu.Lock()
		defer mu.Unlock()
		for _, a := range items {
			a.Normalize()
			if k := a.Key(); k != "" {
				if seen[k] {
					continue
				}
				seen[k] = true
			}
			assets = append(assets, a)
		}
		donePages[page] = true
		saveLocked(false)
	}

	reachedMax := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return cfg.MaxTotal > 0 && len(assets) >= cfg.MaxTotal
	}

	pool := newKeyPool(keys)

	// 第一步：拉首页取 total（除非续传里 page1 已完成）。
	if !donePages[1] {
		idx, key, ok := pool.acquire()
		for ok {
			r := fetch(ctx, query, 1, cfg.Size, key)
			if r.Quota {
				pool.markExhausted(idx)
				idx, key, ok = pool.acquire()
				continue
			}
			pool.release(idx)
			if r.Err != nil {
				if len(assets) > 0 {
					return capAssets(assets, cfg.MaxTotal), nil
				}
				return nil, r.Err
			}
			if r.HasTotal {
				total = r.Total
				hasTotal = true
			}
			collect(1, r.Assets)
			break
		}
		if !ok {
			// 没有可用 key
			return capAssets(assets, cfg.MaxTotal), nil
		}
	}

	// 计算总页数；取不到 total 时走串行翻页兜底。
	if !hasTotal {
		drainSerial(ctx, query, fetch, cfg, pool, collect, reachedMax, &mu, donePages)
		mu.Lock()
		saveLocked(true)
		mu.Unlock()
		return capAssets(assets, cfg.MaxTotal), nil
	}

	limit := total
	if cfg.MaxTotal > 0 && cfg.MaxTotal < limit {
		limit = cfg.MaxTotal
	}
	maxPages := (limit + cfg.Size - 1) / cfg.Size
	if maxPages <= 1 {
		mu.Lock()
		saveLocked(true)
		mu.Unlock()
		return capAssets(assets, cfg.MaxTotal), nil
	}

	// 构造待拉队列：2..maxPages，跳过已完成页。
	q := &pageQueue{}
	for p := 2; p <= maxPages; p++ {
		if !donePages[p] {
			q.push(p)
		}
	}

	workers := cfg.Concurrency
	if uc := pool.usableCount(); uc < workers {
		workers = uc
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			idx, key, ok := pool.acquire()
			if !ok {
				return
			}
			defer func() { pool.release(idx) }()
			for {
				if ctx.Err() != nil || reachedMax() {
					return
				}
				page, has := q.pop()
				if !has {
					return
				}
				r := fetch(ctx, query, page, cfg.Size, key)
				if r.Quota {
					// 当前 key 额度耗尽：移出池，把这一页退回队列，换一个未耗尽 key 续拉。
					pool.markExhausted(idx)
					q.push(page)
					idx, key, ok = pool.acquire()
					if !ok {
						return // 池里没有可用 key 了
					}
					continue
				}
				if r.Err != nil {
					// 非额度的致命错误：跳过该页（不退回，避免死循环）。
					continue
				}
				collect(page, r.Assets)
				if serr := SleepCtx(ctx, cfg.PageGap); serr != nil {
					return
				}
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	saveLocked(true)
	mu.Unlock()
	return capAssets(assets, cfg.MaxTotal), nil
}

// drainSerial 在拿不到 total 时单 worker 串行翻页兜底（仍带 key 接力 + 去重 + 续传）。
func drainSerial(
	ctx context.Context, query string, fetch PageFetcher, cfg ChunkedConfig,
	pool *keyPool, collect func(int, []*models.Asset), reachedMax func() bool,
	mu *sync.Mutex, donePages map[int]bool,
) {
	idx, key, ok := pool.acquire()
	if !ok {
		return
	}
	defer func() { pool.release(idx) }()
	page := 2
	// shortStreak：连续「不满页」计数。单次不满页可能是限流降级/去重导致，
	// 不能立即当末页（会漏采后续页）；连续 2 次不满页才判定结束。
	// 空页仍然立即终止（见下方 r.Err/len==0 分支），流程始终有界。
	shortStreak := 0
	for {
		if ctx.Err() != nil || reachedMax() {
			return
		}
		mu.Lock()
		done := donePages[page]
		mu.Unlock()
		if done {
			page++
			continue
		}
		r := fetch(ctx, query, page, cfg.Size, key)
		if r.Quota {
			pool.markExhausted(idx)
			idx, key, ok = pool.acquire()
			if !ok {
				return
			}
			continue // 同一页换 key 续拉
		}
		if r.Err != nil || len(r.Assets) == 0 {
			return
		}
		collect(page, r.Assets)
		if len(r.Assets) < cfg.Size {
			shortStreak++
			if shortStreak >= 2 {
				return // 连续 2 次不满页 = 确实到尾了
			}
		} else {
			shortStreak = 0
		}
		page++
		if serr := SleepCtx(ctx, cfg.PageGap); serr != nil {
			return
		}
	}
}

func capAssets(a []*models.Asset, max int) []*models.Asset {
	if max > 0 && len(a) > max {
		return a[:max]
	}
	return a
}

// ---------------- key 池（并行多 key 占用） ----------------

type keyEntry struct {
	key       string
	exhausted bool
	inUse     bool
}

// keyPool 线程安全的 key 池：每个 worker 独占一个 key，额度耗尽移出，跳过已耗尽。
type keyPool struct {
	mu      sync.Mutex
	entries []keyEntry
}

func newKeyPool(keys []string) *keyPool {
	e := make([]keyEntry, 0, len(keys))
	for _, k := range keys {
		e = append(e, keyEntry{key: k})
	}
	return &keyPool{entries: e}
}

// acquire 取一个未耗尽且未被占用的 key（标记 inUse）。
func (p *keyPool) acquire() (int, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.entries {
		if !p.entries[i].exhausted && !p.entries[i].inUse {
			p.entries[i].inUse = true
			return i, p.entries[i].key, true
		}
	}
	return -1, "", false
}

func (p *keyPool) release(idx int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if idx >= 0 && idx < len(p.entries) {
		p.entries[idx].inUse = false
	}
}

func (p *keyPool) markExhausted(idx int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if idx >= 0 && idx < len(p.entries) {
		p.entries[idx].exhausted = true
		p.entries[idx].inUse = false
	}
}

func (p *keyPool) usableCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for i := range p.entries {
		if !p.entries[i].exhausted {
			n++
		}
	}
	return n
}

// ---------------- 待拉页队列（支持退回） ----------------

type pageQueue struct {
	mu    sync.Mutex
	pages []int
}

func (q *pageQueue) pop() (int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pages) == 0 {
		return 0, false
	}
	p := q.pages[0]
	q.pages = q.pages[1:]
	return p, true
}

func (q *pageQueue) push(p int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pages = append(q.pages, p)
}

// ---------------- 断点续传 state ----------------

type chunkState struct {
	Engine    string          `json:"engine"`
	Query     string          `json:"query"`
	Total     int             `json:"total"`
	Size      int             `json:"size"`
	DonePages map[int]bool    `json:"done_pages"`
	Assets    []*models.Asset `json:"assets"`
	Finished  bool            `json:"finished"`
	UpdatedAt string          `json:"updated_at"`
}

func stateFilePath(dir, engine, query string) string {
	h := sha1.Sum([]byte(engine + "|" + query))
	return filepath.Join(dir, engine+"_"+hex.EncodeToString(h[:])[:16]+".json")
}

func loadChunkState(path string) (*chunkState, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var st chunkState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, false
	}
	return &st, true
}

func saveChunkState(path string, st *chunkState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
