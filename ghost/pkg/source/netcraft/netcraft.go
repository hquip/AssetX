// Package netcraft Netcraft searchdns —— 按主机名匹配站点（拿同主体/子域）。
// 无官方 JSON API，解析 searchdns.netcraft.com 的 HTML 提取 *.domain 主机名。
// Netcraft 有反爬，失败时静默返回空（被动 OSINT 尽力而为）。
package netcraft

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

const netcraftBase = "https://searchdns.netcraft.com/"

// Netcraft 实现 Netcraft searchdns 数据源。
type Netcraft struct {
	*source.BaseSource
	client *req.Client
}

// NewNetcraft 创建 Netcraft 源。
func NewNetcraft() *Netcraft {
	return &Netcraft{
		BaseSource: source.NewBaseSource("netcraft"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *Netcraft) Name() string      { return s.BaseSource.Name() }
func (s *Netcraft) Accepts() []string { return []string{"domain"} }
func (s *Netcraft) NeedsKey() bool    { return false }

// Search 解析 searchdns 结果，提取 *.domain 主机名。
func (s *Netcraft) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 500}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	resp, err := s.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{"restriction": "site+contains", "host": domain}).
		Get(netcraftBase)
	if err != nil || resp.StatusCode != 200 {
		return nil, nil
	}

	// 容错抓取 HTML 里的 *.domain 主机名（至少一个子域段 + 目标域）。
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
			WithSource(s.Name()).WithTags("netcraft", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
