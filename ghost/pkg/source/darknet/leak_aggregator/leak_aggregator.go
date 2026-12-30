package leak_aggregator

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// LeakAggregator 聚合多个泄露情报源
type LeakAggregator struct {
	*source.BaseSource
	sources []source.Source
}

func NewLeakAggregator(srcs ...source.Source) *LeakAggregator {
	return &LeakAggregator{
		BaseSource: source.NewBaseSource("leak_aggregator"),
		sources:    srcs,
	}
}

func (l *LeakAggregator) Name() string                       { return l.BaseSource.Name() }
func (l *LeakAggregator) Accepts() []string                  { return []string{"domain", "email", "keyword"} }
func (l *LeakAggregator) NeedsKey() bool                     { return false }
func (l *LeakAggregator) SetConfig(cfg map[string]any) error { return l.BaseSource.SetConfig(cfg) }

func (l *LeakAggregator) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 500}
	for _, opt := range opts {
		opt(cfg)
	}
	var all []*models.Asset
	seen := make(map[string]struct{})
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, s := range l.sources {
		// 跳过不接受当前 target 类型的子源
		if !srcAccepts(s, target) {
			continue
		}
		wg.Add(1)
		go func(src source.Source) {
			defer wg.Done()
			defer func() { _ = recover() }() // 防止单源 panic 拖垮聚合
			assets, _ := src.Search(ctx, target, opts...)
			mu.Lock()
			defer mu.Unlock()
			for _, a := range assets {
				key := a.URL
				if key == "" {
					key = a.Title
				}
				if key == "" {
					continue
				}
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				a.Tags = append(a.Tags, "aggregated", "leak", "via:"+src.Name())
				// 高敏类目升级 high-value
				for _, t := range a.Tags {
					if t == "type:credential" || t == "type:document" || t == "leak-hint" {
						a.Tags = append(a.Tags, "high-value")
						break
					}
				}
				a.Source = fmt.Sprintf("leak_aggregator/%s", src.Name())
				all = append(all, a)
				if len(all) >= cfg.MaxAssets {
					return
				}
			}
		}(s)
	}
	wg.Wait()
	if len(all) > cfg.MaxAssets {
		all = all[:cfg.MaxAssets]
	}
	return all, nil
}

// srcAccepts 判断 target 是否在源的 Accepts 列表内
func srcAccepts(s source.Source, target string) bool {
	accepts := s.Accepts()
	if len(accepts) == 0 {
		return true
	}
	isEmail := strings.Contains(target, "@") && strings.Contains(target, ".")
	isIP := false
	for i, c := range target {
		if (c < '0' || c > '9') && c != '.' && c != ':' {
			isIP = false
			break
		}
		if i == len(target)-1 {
			isIP = strings.Count(target, ".") == 3 || strings.Count(target, ":") >= 2
		}
	}
	for _, t := range accepts {
		switch t {
		case "email":
			if isEmail {
				return true
			}
		case "ip":
			if isIP {
				return true
			}
		case "domain":
			if !isEmail && !isIP && strings.Contains(target, ".") {
				return true
			}
		case "keyword", "company":
			return true
		}
	}
	return false
}
