package engine

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
)

// mkAsset 造一条 host hN.example.com:80 的 web 资产，Key() 唯一为 "hN.example.com:web"。
func mkAsset(n int) *models.Asset {
	return models.NewAsset().
		WithHost(fmt.Sprintf("h%d.example.com", n)).
		WithPort(80).
		WithSource("mock")
}

// mockFetcher 可控的分页数据源，用于驱动 ChunkedSearch 测试。
type mockFetcher struct {
	mu        sync.Mutex
	total     int
	size      int
	calls     map[int]int     // page -> 被调用次数
	quotaKeys map[string]bool // 这些 key 直接返回额度耗尽
	dup       bool            // true=所有页都返回相同 50 条（测去重）
}

func (m *mockFetcher) fetch(_ context.Context, _ string, page, size int, key string) PageResult {
	m.mu.Lock()
	if m.calls == nil {
		m.calls = map[int]int{}
	}
	m.calls[page]++
	m.mu.Unlock()

	if m.quotaKeys[key] {
		return PageResult{Quota: true}
	}
	var assets []*models.Asset
	if m.dup {
		for i := 0; i < 50; i++ {
			assets = append(assets, mkAsset(i))
		}
	} else {
		start := (page - 1) * size
		for i := 0; i < size && start+i < m.total; i++ {
			assets = append(assets, mkAsset(start+i))
		}
	}
	return PageResult{Assets: assets, Total: m.total, HasTotal: true}
}

func (m *mockFetcher) called(page int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[page]
}

// TestChunkedParallelCollectsAll 并行分块应完整收集所有页。
func TestChunkedParallelCollectsAll(t *testing.T) {
	m := &mockFetcher{total: 1000, size: 100}
	got, err := ChunkedSearch(context.Background(), "q", []string{"k0", "k1", "k2"}, m.fetch, ChunkedConfig{
		Size: 100, MaxTotal: 5000, Concurrency: 3, PageGap: time.Millisecond, EngineName: "mock",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1000 {
		t.Fatalf("应收集 1000 条，实际 %d", len(got))
	}
	for p := 1; p <= 10; p++ {
		if m.called(p) == 0 {
			t.Errorf("page %d 没有被拉取", p)
		}
	}
}

// TestChunkedKeyRelayOnQuota 当前 key 额度耗尽应自动切下一个 key 续拉，结果完整。
func TestChunkedKeyRelayOnQuota(t *testing.T) {
	m := &mockFetcher{total: 500, size: 100, quotaKeys: map[string]bool{"k0": true}}
	got, err := ChunkedSearch(context.Background(), "q", []string{"k0", "k1"}, m.fetch, ChunkedConfig{
		Size: 100, MaxTotal: 5000, Concurrency: 2, PageGap: time.Millisecond, EngineName: "mock",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 500 {
		t.Fatalf("k0 耗尽切 k1 后应收集 500 条，实际 %d", len(got))
	}
}

// TestChunkedResume 断点续传：已完成页应跳过，只拉未完成页，最终结果完整。
func TestChunkedResume(t *testing.T) {
	dir := t.TempDir()
	// 预置一个未完成的 state：page 1~3 已完成（含 300 条资产），total=1000。
	var stateAssets []*models.Asset
	for n := 0; n < 300; n++ {
		stateAssets = append(stateAssets, mkAsset(n))
	}
	st := &chunkState{
		Engine:    "mock",
		Query:     "q",
		Total:     1000,
		Size:      100,
		DonePages: map[int]bool{1: true, 2: true, 3: true},
		Assets:    stateAssets,
		Finished:  false,
	}
	if err := saveChunkState(stateFilePath(dir, "mock", "q"), st); err != nil {
		t.Fatalf("save state: %v", err)
	}

	m := &mockFetcher{total: 1000, size: 100}
	got, err := ChunkedSearch(context.Background(), "q", []string{"k0", "k1"}, m.fetch, ChunkedConfig{
		Size: 100, MaxTotal: 5000, Concurrency: 2, PageGap: time.Millisecond,
		StateDir: dir, Resume: true, EngineName: "mock",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1000 {
		t.Fatalf("续传后应共 1000 条，实际 %d", len(got))
	}
	for _, p := range []int{1, 2, 3} {
		if m.called(p) != 0 {
			t.Errorf("已完成的 page %d 不应被重新拉取（实际 %d 次）", p, m.called(p))
		}
	}
	for p := 4; p <= 10; p++ {
		if m.called(p) == 0 {
			t.Errorf("未完成的 page %d 应被拉取", p)
		}
	}
}

// TestChunkedDedup 跨页重叠资产应按 Asset.Key() 去重。
func TestChunkedDedup(t *testing.T) {
	m := &mockFetcher{total: 500, size: 100, dup: true}
	got, err := ChunkedSearch(context.Background(), "q", []string{"k0"}, m.fetch, ChunkedConfig{
		Size: 100, MaxTotal: 5000, Concurrency: 1, PageGap: time.Millisecond, EngineName: "mock",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 50 {
		t.Fatalf("所有页返回相同 50 条，去重后应为 50，实际 %d", len(got))
	}
}
