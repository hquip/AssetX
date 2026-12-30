// Package threatbook 微步在线 ThreatBook —— 国内威胁情报，子域/域名情报。
// API: GET https://api.threatbook.cn/v3/domain/sub_domains?apikey=<key>&resource=<domain>
// 返回 {response_code:0, data:{sub_domains:{total, data:[...]}}}。免费社区版有额度。
package threatbook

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

const threatbookBase = "https://api.threatbook.cn/v3"

// ThreatBook 实现微步在线数据源。
type ThreatBook struct {
	*source.BaseSource
	client *req.Client
}

// NewThreatBook 创建微步在线源。
func NewThreatBook() *ThreatBook {
	return &ThreatBook{
		BaseSource: source.NewBaseSource("threatbook"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *ThreatBook) Name() string      { return s.BaseSource.Name() }
func (s *ThreatBook) Accepts() []string { return []string{"domain"} }
func (s *ThreatBook) NeedsKey() bool    { return true }

// Search 查询域名的子域（微步子域情报）。
func (s *ThreatBook) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 2000}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}
	key := s.BaseSource.Key()
	if key == "" {
		return nil, fmt.Errorf("threatbook needs api key")
	}

	resp, err := s.client.R().
		SetContext(ctx).
		SetQueryParams(map[string]string{"apikey": key, "resource": domain}).
		Get(threatbookBase + "/domain/sub_domains")
	if err != nil || resp.StatusCode != 200 || !gjson.Valid(resp.String()) {
		return nil, nil
	}
	data := gjson.Parse(resp.String())
	if data.Get("response_code").Int() != 0 {
		return nil, fmt.Errorf("threatbook: %s", data.Get("verbose_msg").String())
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	for _, sub := range data.Get("data.sub_domains.data").Array() {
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
			WithSource(s.Name()).WithTags("threatbook", "subdomain"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
