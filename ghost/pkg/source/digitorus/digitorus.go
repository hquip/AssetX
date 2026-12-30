// Package digitorus Digitorus certificatedetails.com —— 免 key 证书子域。
// GET https://certificatedetails.com/<domain>  →  HTML，从中正则提取 *.domain 主机名。
package digitorus

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

const digitorusBase = "https://certificatedetails.com/"

// Digitorus 实现 certificatedetails.com 数据源。
type Digitorus struct {
	*source.BaseSource
	client *req.Client
}

// NewDigitorus 创建 Digitorus 源。
func NewDigitorus() *Digitorus {
	return &Digitorus{
		BaseSource: source.NewBaseSource("digitorus"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *Digitorus) Name() string      { return s.BaseSource.Name() }
func (s *Digitorus) Accepts() []string { return []string{"domain"} }
func (s *Digitorus) NeedsKey() bool    { return false }

// Search 解析证书详情页，提取 *.domain 主机名。
func (s *Digitorus) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 2000}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	resp, err := s.client.R().SetContext(ctx).Get(digitorusBase + domain)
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
			WithSource(s.Name()).WithTags("digitorus", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
