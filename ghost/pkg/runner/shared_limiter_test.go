package runner

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// countingSource 记录同时在跑的 Search 数量的峰值。
type countingSource struct {
	*source.BaseSource
	inFlight *int64
	peak     *int64
}

func (s *countingSource) Accepts() []string { return []string{"domain"} }

func (s *countingSource) Search(ctx context.Context, _ string, _ ...source.SearchOption) ([]*models.Asset, error) {
	cur := atomic.AddInt64(s.inFlight, 1)
	for {
		old := atomic.LoadInt64(s.peak)
		if cur <= old || atomic.CompareAndSwapInt64(s.peak, old, cur) {
			break
		}
	}
	// 停留足够久，让别的 goroutine 有机会挤进来——不睡就测不出峰值。
	time.Sleep(20 * time.Millisecond)
	atomic.AddInt64(s.inFlight, -1)
	return nil, nil
}

// TestSharedLimiterCapsConcurrencyAcrossRunners 是目标级并行的安全底线测试。
//
// 目标级并行要给每路 worker 一份独立的 source 注册表（source 实例持有可变的
// key/cookie/client，共用会互相覆盖），于是每路都得有自己的 Runner。如果这些
// Runner 各建一个 Limiter，实际并发就会变成 worker 数 x MaxConcurrency——
// 用户设 20 实际跑 80，等于绕过他设的上限去打对方站点、烧 API 配额。
// NewRunnerWithLimiter 让它们共用一个 Limiter，这里断言峰值真的被卡住。
func TestSharedLimiterCapsConcurrencyAcrossRunners(t *testing.T) {
	const (
		maxConc   = 3
		workers   = 4
		numSrc    = 6
		perWorker = 2 // 每路 worker 跑几个目标
	)

	var inFlight, peak int64
	// 每路 worker 一份独立注册表，模拟 server.freshRunSources 的行为。
	newRegistry := func() (map[string]source.Source, []string) {
		srcs := map[string]source.Source{}
		var names []string
		for i := 0; i < numSrc; i++ {
			name := string(rune('a' + i))
			srcs[name] = &countingSource{
				BaseSource: source.NewBaseSource(name),
				inFlight:   &inFlight,
				peak:       &peak,
			}
			names = append(names, name)
		}
		return srcs, names
	}

	baseSrcs, names := newRegistry()
	cfg := &Config{EnabledSources: names, MaxConcurrency: maxConc}
	lead := NewRunner(cfg, baseSrcs)

	runners := []*Runner{lead}
	for w := 1; w < workers; w++ {
		srcs, _ := newRegistry()
		runners = append(runners, NewRunnerWithLimiter(cfg, srcs, lead.Limiter()))
	}

	var wg sync.WaitGroup
	for _, r := range runners {
		wg.Add(1)
		go func(r *Runner) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if _, err := r.Run(context.Background(), "example.com"); err != nil {
					t.Errorf("Run: %v", err)
					return
				}
			}
		}(r)
	}
	wg.Wait()

	got := atomic.LoadInt64(&peak)
	if got > maxConc {
		t.Fatalf("同时在跑的 source 峰值 = %d，超过了 MaxConcurrency=%d —— 共享 Limiter 没起作用", got, maxConc)
	}
	// 反向断言：并行确实发生了。峰值恒为 1 说明其实还是串行，这个测试就没意义了。
	if got < 2 {
		t.Fatalf("峰值只有 %d，并行没真正发生，测试没有覆盖到目标行为", got)
	}
	if left := atomic.LoadInt64(&inFlight); left != 0 {
		t.Fatalf("跑完后还有 %d 个 Search 在飞，计数没配平", left)
	}
}

// TestRunnerLimiterAccessorReturnsSameInstance 防止日后有人把 Limiter() 改成
// 返回副本或新建实例——那样共享就静默失效，并发上限被绕过且没有任何报错。
func TestRunnerLimiterAccessorReturnsSameInstance(t *testing.T) {
	srcs := map[string]source.Source{"a": &countingSource{
		BaseSource: source.NewBaseSource("a"),
		inFlight:   new(int64),
		peak:       new(int64),
	}}
	cfg := &Config{EnabledSources: []string{"a"}, MaxConcurrency: 2}
	r := NewRunner(cfg, srcs)
	if r.Limiter() == nil {
		t.Fatal("Limiter() 返回 nil")
	}
	if r.Limiter() != r.Limiter() {
		t.Fatal("Limiter() 每次返回不同实例，共享会失效")
	}
	shared := NewRunnerWithLimiter(cfg, srcs, r.Limiter())
	if shared.Limiter() != r.Limiter() {
		t.Fatal("NewRunnerWithLimiter 没有沿用传入的 Limiter")
	}
}

// TestNewRunnerWithNilLimiterFallsBackToOwn 断言传 nil 时行为与 NewRunner 一致，
// 不会 panic 也不会留空 Limiter。
func TestNewRunnerWithNilLimiterFallsBackToOwn(t *testing.T) {
	srcs := map[string]source.Source{"a": &countingSource{
		BaseSource: source.NewBaseSource("a"),
		inFlight:   new(int64),
		peak:       new(int64),
	}}
	r := NewRunnerWithLimiter(&Config{EnabledSources: []string{"a"}, MaxConcurrency: 2}, srcs, nil)
	if r.Limiter() == nil {
		t.Fatal("传 nil 时应自建 Limiter，得到 nil")
	}
	if _, err := r.Run(context.Background(), "example.com"); err != nil {
		t.Fatalf("Run: %v", err)
	}
}
