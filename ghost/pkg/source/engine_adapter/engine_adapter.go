// Package engine_adapter 将 pkg/engine.Engine 适配为 source.Source 接口
package engine_adapter

import (
	"context"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// Adapter 将 engine.Engine 适配为 source.Source
type Adapter struct {
	*source.BaseSource
	engine engine.Engine
}

// New 创建适配器
func New(name string, e engine.Engine) *Adapter {
	return &Adapter{
		BaseSource: source.NewBaseSource(name),
		engine:     e,
	}
}

// Accepts 接受的输入类型
func (a *Adapter) Accepts() []string {
	return []string{"domain", "ip", "keyword", "company"}
}

// NeedsKey 是否需要 API Key
func (a *Adapter) NeedsKey() bool { return true }

// SetKey 透传到引擎
func (a *Adapter) SetKey(k string) {
	a.BaseSource.SetKey(k)
	a.engine.SetKey(k)
}

// SetConfig 解析 keys/key/proxy/timeout 并下发到引擎
func (a *Adapter) SetConfig(cfg map[string]any) error {
	_ = a.BaseSource.SetConfig(cfg)
	if v, ok := cfg["key"].(string); ok && v != "" {
		a.engine.SetKey(v)
	}
	if v, ok := cfg["keys"].([]string); ok && len(v) > 0 {
		a.engine.SetKeys(v)
	} else if v, ok := cfg["keys"].([]any); ok {
		keys := make([]string, 0, len(v))
		for _, k := range v {
			if s, ok := k.(string); ok {
				keys = append(keys, s)
			}
		}
		if len(keys) > 0 {
			a.engine.SetKeys(keys)
		}
	}
	if v, ok := cfg["proxy"].(string); ok && v != "" {
		a.engine.SetProxy(v)
	}
	if v, ok := cfg["timeout"].(int); ok && v > 0 {
		a.engine.SetTimeout(time.Duration(v) * time.Second)
	}
	return nil
}

// Search 执行搜索
// MaxAssets=0 explicitly disables the local result-count cutoff. Positive
// values become the engine's pagination stopping condition.
func (a *Adapter) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	engineOpts := []engine.SearchOption{engine.WithMaxTotal(cfg.MaxAssets)}
	// 透传 config 里的 size（每页条数）；缺省走引擎自身默认。
	// 修复：此前 size 不透传，引擎固定 100/页，config 的 size:500 不生效。
	if sz := sizeFromConfig(a.BaseSource.Config()); sz > 0 {
		engineOpts = append(engineOpts, engine.WithSize(sz))
	}
	// 把裸目标(域名/IP/URL)转成该引擎原生字段查询，并把高级 DSL 翻译成该引擎方言。
	// 不支持 OR 的引擎(shodan)会把顶层 OR 拆成多条查询，分别请求后合并
	// （上层 runner 再做全局去重）。
	queries := core.BuildEngineQueries(a.engine.Name(), target)
	if len(queries) == 1 {
		return a.engine.Search(ctx, queries[0], engineOpts...)
	}
	var all []*models.Asset
	var firstErr error
	for _, q := range queries {
		assets, err := a.engine.Search(ctx, q, engineOpts...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		all = append(all, assets...)
	}
	return all, firstErr
}

// sizeFromConfig 从 source 配置里读 size（每页条数）；缺省/非法返回 0。
func sizeFromConfig(cfg map[string]any) int {
	if cfg == nil {
		return 0
	}
	switch v := cfg["size"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}
