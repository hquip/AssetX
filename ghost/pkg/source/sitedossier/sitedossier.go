// Package sitedossier SiteDossier —— 老牌免 key 子域库（HTML，有反爬，尽力而为）。
// GET http://www.sitedossier.com/parentdomain/<domain>  →  HTML，正则提取 *.domain。
package sitedossier

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

const sitedossierBase = "http://www.sitedossier.com/parentdomain/"

// SiteDossier 实现 SiteDossier 数据源。
type SiteDossier struct {
	*source.BaseSource
	client *req.Client
}

// NewSiteDossier 创建 SiteDossier 源。
func NewSiteDossier() *SiteDossier {
	return &SiteDossier{
		BaseSource: source.NewBaseSource("sitedossier"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *SiteDossier) Name() string      { return s.BaseSource.Name() }
func (s *SiteDossier) Accepts() []string { return []string{"domain"} }
func (s *SiteDossier) NeedsKey() bool    { return false }

// Search 解析 SiteDossier 页面，提取 *.domain 主机名（仅首页，避免触发反爬）。
func (s *SiteDossier) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 2000}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	resp, err := s.client.R().SetContext(ctx).Get(sitedossierBase + domain)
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
			WithSource(s.Name()).WithTags("sitedossier", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
