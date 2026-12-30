// Package postman_leak 通过 Postman 公开搜索接口发现与目标相关的公开 workspace /
// collection / API。企业常把内部接口集合误设为 public，泄露内部 API 结构、端点、
// 环境变量甚至凭据示例——是高价值的被动信息源。
//
// 接口说明（实测 2026-08，未公开内部接口，格式可能随 Postman 前端变动）：
//
//	POST https://www.postman.com/_api/ws/proxy
//	body: {"service":"search","method":"POST","path":"/search-all",
//	       "body":{"queryText":"<target>","limit":N,"scope":[...]}}
//	响应: data.workspace[].document { id,name,slug,publisherHandle,... }
//
// 公开 URL 由 publisherHandle + slug 构造：https://www.postman.com/{handle}/{slug}/
package postman_leak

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

const postmanProxyURL = "https://www.postman.com/_api/ws/proxy"

// PostmanLeak Postman 公开资产搜索数据源
type PostmanLeak struct {
	*source.BaseSource
	client *req.Client
}

// NewPostmanLeak 创建 PostmanLeak
func NewPostmanLeak() *PostmanLeak {
	s := &PostmanLeak{BaseSource: source.NewBaseSource("postman_leak")}
	s.buildClient()
	return s
}

func (s *PostmanLeak) Name() string      { return s.BaseSource.Name() }
func (s *PostmanLeak) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *PostmanLeak) NeedsKey() bool    { return false }

func (s *PostmanLeak) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	if v, ok := cfg["proxy"].(string); ok && v != "" {
		s.client.SetProxyURL(v)
	}
	return nil
}

func (s *PostmanLeak) buildClient() {
	s.client = source.NewClient().
		SetTimeout(25*time.Second).
		SetUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36").
		SetCommonHeader("Content-Type", "application/json").
		SetCommonHeader("Referer", "https://www.postman.com/search")
}

func (s *PostmanLeak) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 50}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 50
	}
	if s.client == nil {
		s.buildClient()
	}
	if strings.TrimSpace(target) == "" {
		return nil, fmt.Errorf("postman_leak: empty target")
	}

	limit := cfg.MaxAssets
	if limit > 100 {
		limit = 100
	}
	// scope 覆盖 workspace/collection/api/request；request 级可能带真实端点 URL
	body := map[string]any{
		"service": "search",
		"method":  "POST",
		"path":    "/search-all",
		"body": map[string]any{
			"queryText": target,
			"limit":     limit,
			"scope":     []string{"workspace", "collection", "api", "request"},
		},
	}

	resp, err := s.client.R().SetContext(ctx).SetBodyJsonMarshal(body).Post(postmanProxyURL)
	if err != nil {
		return nil, fmt.Errorf("postman_leak: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("postman_leak: status %d", resp.StatusCode)
	}
	raw := resp.String()
	if !gjson.Valid(raw) {
		return nil, fmt.Errorf("postman_leak: invalid json")
	}

	targetLower := strings.ToLower(target)
	seen := map[string]struct{}{}
	var assets []*models.Asset
	// 结果数组挂在 data.workspace（无论 entityType 是什么，Postman 都放这里）
	for _, item := range gjson.Get(raw, "data.workspace").Array() {
		doc := item.Get("document")
		id := doc.Get("id").String()
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}

		name := doc.Get("nameRaw").String()
		if name == "" {
			name = doc.Get("name").String()
		}
		handle := doc.Get("publisherHandle").String()
		slug := doc.Get("slug").String()
		entityType := doc.Get("entityType").String()
		if entityType == "" {
			entityType = doc.Get("documentType").String()
		}

		// request 级实体可能直接带端点 URL
		endpointURL := doc.Get("url").String()
		// 公开 workspace/collection URL：handle + slug 都在才可靠构造
		pubURL := endpointURL
		if pubURL == "" && handle != "" && slug != "" {
			pubURL = fmt.Sprintf("https://www.postman.com/%s/%s/", handle, slug)
		}

		a := models.NewAsset().
			WithTitle(fmt.Sprintf("[Postman/%s] %s", entityType, name)).
			WithSource(s.Name()).
			WithTags("postman", "leak", "api-doc").
			WithRaw("entity_type", entityType).
			WithRaw("postman_id", id)
		if pubURL != "" {
			a.WithURL(pubURL)
		}
		if handle != "" {
			a.WithRaw("publisher", handle)
			a.WithOrg(doc.Get("publisherName").String())
		}
		if v := doc.Get("visibilityStatus").String(); v != "" {
			a.WithRaw("visibility", v)
		}
		if v := doc.Get("collectionCount").Int(); v > 0 {
			a.WithRaw("collection_count", fmt.Sprintf("%d", v))
		}
		if v := doc.Get("description").String(); v != "" {
			a.WithRaw("description", truncate(v, 300))
		}
		// 命中相关性标记：名称/描述含目标关键字
		if strings.Contains(strings.ToLower(name), targetLower) ||
			strings.Contains(strings.ToLower(doc.Get("description").String()), targetLower) {
			a.WithTags("name-match")
		}

		assets = append(assets, a)
		if len(assets) >= cfg.MaxAssets {
			break
		}
	}
	return assets, nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
