// Package subdomaincenter subdomain.center —— 免 key 子域聚合（质量较高）。
// API: GET https://api.subdomain.center/?domain=<domain>  →  JSON ["sub.x.com", ...]
package subdomaincenter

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

const subcenterBase = "https://api.subdomain.center/"

// SubdomainCenter 实现 subdomain.center 数据源。
type SubdomainCenter struct {
	*source.BaseSource
	client *req.Client
}

// NewSubdomainCenter 创建 subdomain.center 源。
func NewSubdomainCenter() *SubdomainCenter {
	return &SubdomainCenter{
		BaseSource: source.NewBaseSource("subdomaincenter"),
		client:     source.NewClient().SetTimeout(40 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *SubdomainCenter) Name() string      { return s.BaseSource.Name() }
func (s *SubdomainCenter) Accepts() []string { return []string{"domain"} }
func (s *SubdomainCenter) NeedsKey() bool    { return false }

// Search 查询域名的子域。
func (s *SubdomainCenter) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	resp, err := s.client.R().SetContext(ctx).SetQueryParam("domain", domain).Get(subcenterBase)
	if err != nil {
		return nil, fmt.Errorf("subdomaincenter request: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("subdomaincenter HTTP status %d", resp.StatusCode)
	}
	if !gjson.Valid(resp.String()) || !gjson.Parse(resp.String()).IsArray() {
		return nil, fmt.Errorf("subdomaincenter invalid response: expected JSON array")
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	for _, sub := range gjson.Parse(resp.String()).Array() {
		host := strings.ToLower(strings.TrimSpace(sub.String()))
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, models.NewAsset().
			WithDomain(host).WithHost(host).
			WithSource(s.Name()).WithTags("subdomaincenter", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
