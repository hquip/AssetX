// Package ransomlook ransomlook.io 勒索团伙/暗网泄露监控（clearnet API，免 key）。
// GET https://www.ransomlook.io/api/recent  →  最近受害 posts；本地按目标关键词过滤。
// 用途：判断目标是否近期出现在勒索团伙的泄露站点。
package ransomlook

import (
	"context"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const ransomlookRecent = "https://www.ransomlook.io/api/recent"

// RansomLook 实现 ransomlook.io 数据源。
type RansomLook struct {
	*source.BaseSource
	client *req.Client
}

// NewRansomLook 创建 ransomlook 源。
func NewRansomLook() *RansomLook {
	return &RansomLook{
		BaseSource: source.NewBaseSource("ransomlook"),
		client:     source.NewClient().SetTimeout(40 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *RansomLook) Name() string      { return s.BaseSource.Name() }
func (s *RansomLook) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *RansomLook) NeedsKey() bool    { return false }

// Search 拉最近勒索 posts，本地匹配目标。
func (s *RansomLook) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 500}
	for _, opt := range opts {
		opt(cfg)
	}
	kw := strings.ToLower(strings.TrimSpace(target))
	if kw == "" {
		return nil, nil
	}
	// 取主体词（bohaibank.com → bohaibank），提高命中率
	needle := kw
	if i := strings.Index(needle, "."); i > 0 {
		needle = needle[:i]
	}

	resp, err := s.client.R().SetContext(ctx).Get(ransomlookRecent)
	if err != nil || resp.StatusCode != 200 || !gjson.Valid(resp.String()) {
		return nil, nil
	}

	var out []*models.Asset
	for _, p := range gjson.Parse(resp.String()).Array() {
		title := p.Get("post_title").String()
		group := p.Get("group_name").String()
		desc := p.Get("description").String()
		hay := strings.ToLower(title + " " + desc)
		if !strings.Contains(hay, kw) && !strings.Contains(hay, needle) {
			continue
		}
		out = append(out, models.NewAsset().
			WithTitle("[Ransom:"+group+"] "+title).
			WithSource(s.Name()).
			WithTags("ransomlook", "darknet", "ransomware").
			WithRaw("group", group).
			WithRaw("discovered", p.Get("discovered").String()).
			WithRaw("description", desc))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
