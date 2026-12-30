// Package anubis Anubis-DB (jldc.me) —— 免 key 子域库。
// API: GET https://jldc.me/anubis/subdomains/<domain>  →  JSON ["sub.x.com", ...]
package anubis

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

const anubisBase = "https://jldc.me/anubis/subdomains/"

// Anubis 实现 Anubis-DB 数据源。
type Anubis struct {
	*source.BaseSource
	client *req.Client
}

// NewAnubis 创建 Anubis 源。
func NewAnubis() *Anubis {
	return &Anubis{
		BaseSource: source.NewBaseSource("anubis"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *Anubis) Name() string      { return s.BaseSource.Name() }
func (s *Anubis) Accepts() []string { return []string{"domain"} }
func (s *Anubis) NeedsKey() bool    { return false }

// Search 查询域名的子域。
func (s *Anubis) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	resp, err := s.client.R().SetContext(ctx).Get(anubisBase + domain)
	if err != nil {
		return nil, fmt.Errorf("anubis request: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("anubis HTTP status %d", resp.StatusCode)
	}
	if !gjson.Valid(resp.String()) || !gjson.Parse(resp.String()).IsArray() {
		return nil, fmt.Errorf("anubis invalid response: expected JSON array")
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	for _, sub := range gjson.Parse(resp.String()).Array() {
		host := strings.ToLower(strings.TrimSpace(sub.String()))
		host = strings.TrimPrefix(host, "*.") // 剥通配符前缀，保证跨源去重命中
		host = strings.TrimRight(host, ".")
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, models.NewAsset().
			WithDomain(host).WithHost(host).
			WithSource(s.Name()).WithTags("anubis", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
