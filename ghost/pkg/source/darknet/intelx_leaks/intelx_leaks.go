package intelx_leaks

import (
	"context"
	"fmt"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// IntelXLeaks 实现 IntelX 泄露情报
type IntelXLeaks struct {
	*source.BaseSource
	client  *req.Client
	baseURL string
}

// NewIntelXLeaks 创建 IntelXLeaks
func NewIntelXLeaks() *IntelXLeaks {
	i := &IntelXLeaks{
		BaseSource: source.NewBaseSource("intelx_leaks"),
		baseURL:    "https://2.intelx.io",
	}
	i.buildClient()
	return i
}

// Name 返回名称
func (i *IntelXLeaks) Name() string {
	return i.BaseSource.Name()
}

// Accepts 接受的输入类型
func (i *IntelXLeaks) Accepts() []string {
	return []string{"domain", "email", "keyword"}
}

// NeedsKey 是否需要 API Key
func (i *IntelXLeaks) NeedsKey() bool {
	return true
}

// SetKey 设置 API Key
func (i *IntelXLeaks) SetKey(key string) {
	i.BaseSource.SetKey(key)
	i.buildClient()
}

// SetConfig 设置配置
func (i *IntelXLeaks) SetConfig(cfg map[string]any) error {
	_ = i.BaseSource.SetConfig(cfg)
	i.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (i *IntelXLeaks) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if i.BaseSource.Key() != "" {
		c.SetCommonHeader("x-key", i.BaseSource.Key())
	}
	i.client = c
}

// Search 执行搜索
func (i *IntelXLeaks) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	if i.client == nil {
		i.buildClient()
	}
	cfg := &source.SearchConfig{
		MaxAssets: 50,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	// IntelX 无需单独 init，直接 POST 搜索接口

	// 构造泄露搜索请求
	searchReq := map[string]any{
		"term":       target,
		"maxresults": cfg.MaxAssets,
		"media":      0,
		"target":     5, // 5=leaks
	}
	u := i.baseURL + "/intelligent/search"
	resp, err := i.client.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBodyJsonMarshal(searchReq).
		Post(u)
	if err != nil {
		return nil, fmt.Errorf("search request: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("intelx leaks status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	id := data.Get("id").String()
	if id == "" {
		return nil, fmt.Errorf("no search id")
	}

	// 轮询结果
	var allAssets []*models.Asset
	for start := time.Now(); time.Since(start) < 60*time.Second; {
		resultURL := fmt.Sprintf("%s/intelligent/search/result?id=%s", i.baseURL, id)
		resp, err := i.client.R().SetContext(ctx).Get(resultURL)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		if resp.StatusCode != 200 {
			time.Sleep(2 * time.Second)
			continue
		}
		body := resp.String()
		if !gjson.Valid(body) {
			time.Sleep(2 * time.Second)
			continue
		}
		result := gjson.Parse(body)
		if result.Get("status").Int() == 0 {
			// 成功
			for _, item := range result.Get("selectors").Array() {
				selector := item.Get("selector").String()
				typ := item.Get("type").String()
				asset := models.NewAsset().
					WithTitle(fmt.Sprintf("[IntelX Leaks] %s", selector)).
					WithSource(i.Name()).
					WithTags("intelx", "leak", "darknet").
					WithRaw("selector", selector).
					WithRaw("type", typ)
				allAssets = append(allAssets, asset)
			}
			break
		}
		time.Sleep(2 * time.Second)
	}
	if len(allAssets) > cfg.MaxAssets {
		allAssets = allAssets[:cfg.MaxAssets]
	}
	return allAssets, nil
}
