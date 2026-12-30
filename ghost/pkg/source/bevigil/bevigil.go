// Package bevigil BeVigil OSINT —— 从移动 APP 反编译数据里挖子域/接口/泄露密钥。
// API: GET https://osint.bevigil.com/api/<domain>/subdomains/   Header: X-Access-Token: <key>
// 免费注册即可拿 key，是移动资产侦察的金矿。
package bevigil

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

const bevigilBase = "https://osint.bevigil.com/api"

// BeVigil 实现 BeVigil OSINT 数据源。
type BeVigil struct {
	*source.BaseSource
	client *req.Client
}

// NewBeVigil 创建 BeVigil 源。
func NewBeVigil() *BeVigil {
	return &BeVigil{
		BaseSource: source.NewBaseSource("bevigil"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *BeVigil) Name() string      { return s.BaseSource.Name() }
func (s *BeVigil) Accepts() []string { return []string{"domain"} }
func (s *BeVigil) NeedsKey() bool    { return true }

// Search 查询域名的子域（来自移动 APP 反编译）。
func (s *BeVigil) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}
	key := s.BaseSource.Key()
	if key == "" {
		return nil, fmt.Errorf("bevigil needs api key")
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	add := func(host string) bool {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			return true
		}
		if _, ok := seen[host]; ok {
			return true
		}
		seen[host] = struct{}{}
		out = append(out, models.NewAsset().
			WithDomain(host).WithHost(host).
			WithSource(s.Name()).WithTags("bevigil", "subdomain", "mobile-osint"))
		return cfg.MaxAssets <= 0 || len(out) < cfg.MaxAssets
	}

	resp, err := s.client.R().
		SetContext(ctx).
		SetHeaders(map[string]string{"X-Access-Token": key, "Accept": "application/json"}).
		Get(fmt.Sprintf("%s/%s/subdomains/", bevigilBase, domain))
	if err != nil {
		return out, nil
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, fmt.Errorf("bevigil http %d (key bad)", resp.StatusCode)
	}
	if resp.StatusCode == 200 && gjson.Valid(resp.String()) {
		for _, sub := range gjson.Parse(resp.String()).Get("subdomains").Array() {
			if !add(sub.String()) {
				return out, nil
			}
		}
	}
	return out, nil
}
