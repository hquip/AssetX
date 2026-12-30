// Package ip138 ip138.com 子域查询（国内，被动，HTML 解析）。
// GET https://site.ip138.com/<domain>/domain.htm  →  HTML，正则提取 *.domain。
package ip138

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

const ip138Base = "https://site.ip138.com/"

// IP138 实现 ip138.com 子域数据源。
type IP138 struct {
	*source.BaseSource
	client *req.Client
}

// NewIP138 创建 ip138 源。
func NewIP138() *IP138 {
	return &IP138{
		BaseSource: source.NewBaseSource("ip138"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *IP138) Name() string      { return s.BaseSource.Name() }
func (s *IP138) Accepts() []string { return []string{"domain"} }
func (s *IP138) NeedsKey() bool    { return false }

// Search 解析 ip138 子域页面，提取 *.domain 主机名。
func (s *IP138) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 2000}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	resp, err := s.client.R().SetContext(ctx).Get(ip138Base + domain + "/domain.htm")
	if err != nil || resp.StatusCode != 200 {
		return nil, nil
	}

	re := regexp.MustCompile(`(?i)([a-z0-9_](?:[a-z0-9_\-]*\.)+` + regexp.QuoteMeta(domain) + `)`)
	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	for _, m := range re.FindAllString(resp.String(), -1) {
		host := strings.ToLower(strings.TrimSpace(m))
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, models.NewAsset().
			WithDomain(host).WithHost(host).
			WithSource(s.Name()).WithTags("ip138", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
