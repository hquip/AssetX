// Package builtwith BuiltWith Free API —— 被动获取目标域名的技术栈指纹。
// API: GET https://api.builtwith.com/free1/api.json?KEY=<key>&LOOKUP=<domain>
// 返回 {Results:[{Result:{Paths:[{Technologies:[{Name,Tag}]}]}}]}。
package builtwith

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const builtwithBase = "https://api.builtwith.com/free1/api.json"

// BuiltWith 实现 BuiltWith 技术栈数据源。
type BuiltWith struct {
	*source.BaseSource
	client *req.Client
}

// NewBuiltWith 创建 BuiltWith 源。
func NewBuiltWith() *BuiltWith {
	return &BuiltWith{
		BaseSource: source.NewBaseSource("builtwith"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *BuiltWith) Name() string      { return s.BaseSource.Name() }
func (s *BuiltWith) Accepts() []string { return []string{"domain"} }
func (s *BuiltWith) NeedsKey() bool    { return true }

// Search 查询域名的技术栈，聚合成一条资产（Products 列出组件）。
func (s *BuiltWith) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 500}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}
	key := s.BaseSource.Key()
	if key == "" {
		return nil, fmt.Errorf("builtwith needs api key")
	}

	resp, err := s.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{"KEY": key, "LOOKUP": domain}).
		Get(builtwithBase)
	if err != nil || resp.StatusCode != 200 || !gjson.Valid(resp.String()) {
		return nil, nil
	}
	data := gjson.Parse(resp.String())

	var products []string
	seen := make(map[string]struct{}, 64)
	for _, res := range data.Get("Results").Array() {
		for _, path := range res.Get("Result.Paths").Array() {
			for _, tech := range path.Get("Technologies").Array() {
				name := strings.TrimSpace(tech.Get("Name").String())
				if name == "" {
					continue
				}
				if _, ok := seen[name]; ok {
					continue
				}
				seen[name] = struct{}{}
				products = append(products, name)
			}
		}
	}
	if len(products) == 0 {
		return nil, nil
	}
	a := models.NewAsset().
		WithDomain(domain).WithHost(domain).
		WithSource(s.Name()).WithTags("builtwith", "tech-stack")
	limit := cfg.MaxAssets
	for i, p := range products {
		if limit > 0 && i >= limit {
			break
		}
		a = a.WithProduct(p)
	}
	return []*models.Asset{a}, nil
}
