package hunter

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const (
	defaultHunterURL = "https://hunter.qianxin.com/openApi/search"
	defaultSize      = 100
)

// Hunter 实现 Hunter 引擎
type Hunter struct {
	*engine.BaseEngine
	client  *req.Client
	baseURL string
}

// NewHunter 创建 Hunter 引擎
func NewHunter() *Hunter {
	h := &Hunter{
		BaseEngine: engine.NewBaseEngine("hunter"),
		baseURL:    defaultHunterURL,
	}
	return h
}

// Name 返回引擎名称
func (h *Hunter) Name() string {
	return h.BaseEngine.Name()
}

// SetProxy 设置代理
func (h *Hunter) SetProxy(proxy string) {
	h.BaseEngine.SetProxy(proxy)
	h.buildClient()
}

// SetTimeout 设置超时
func (h *Hunter) SetTimeout(timeout time.Duration) {
	h.BaseEngine.SetTimeout(timeout)
	h.buildClient()
}

// SetKey 设置 API Key
func (h *Hunter) SetKey(key string) {
	h.BaseEngine.SetKey(key)
	h.buildClient()
}

// SetKeys 设置多个 API Key
func (h *Hunter) SetKeys(keys []string) {
	h.BaseEngine.SetKeys(keys)
	h.buildClient()
}

// buildClient 构建 HTTP 客户端
func (h *Hunter) buildClient() {
	c := req.C()
	c.SetTimeout(h.BaseEngine.Timeout())
	if h.BaseEngine.Proxy() != "" {
		c.SetProxyURL(h.BaseEngine.Proxy())
	}
	c.SetUserAgent(h.BaseEngine.UserAgent())
	h.client = c
}

// Search 执行搜索（委托统一分块采集器：并行分块 + key 接力 + 断点续传 + 去重）。
func (h *Hunter) Search(ctx context.Context, query string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if h.client == nil {
		h.buildClient()
	}
	cfg := &engine.SearchConfig{
		Size:     defaultSize,
		MaxTotal: 5000,
		Timeout:  h.BaseEngine.Timeout(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return engine.ChunkedSearch(ctx, query, h.BaseEngine.Keys(), h.fetchPage, engine.ChunkedConfig{
		Size:        cfg.Size,
		MaxTotal:    cfg.MaxTotal,
		Concurrency: h.BaseEngine.Concurrency(),
		StateDir:    h.BaseEngine.StateDir(),
		Resume:      h.BaseEngine.Resume(),
		EngineName:  h.Name(),
	})
}

// fetchPage 拉取并解析 Hunter 第 page 页。Hunter API 要求 search 为 URL-safe base64。
func (h *Hunter) fetchPage(ctx context.Context, query string, page, size int, key string) engine.PageResult {
	resp, err := engine.DoWithRetry(ctx, nil, engine.RetryConfig{}, func() (*req.Response, error) {
		u, perr := url.Parse(h.baseURL)
		if perr != nil {
			return nil, fmt.Errorf("parse url: %w", perr)
		}
		q := u.Query()
		q.Set("api-key", key)
		q.Set("search", base64.URLEncoding.EncodeToString([]byte(query)))
		q.Set("page", strconv.Itoa(page))
		q.Set("page_size", strconv.Itoa(size))
		q.Set("is_web", "3")
		u.RawQuery = q.Encode()
		return h.client.R().
			SetContext(ctx).
			Get(u.String())
	})
	if err != nil {
		return engine.PageResult{Err: fmt.Errorf("request hunter: %w", err)}
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429 {
			return engine.PageResult{Quota: true} // key 失效/限速 → 切下一个 key
		}
		return engine.PageResult{Err: fmt.Errorf("hunter api status %d", resp.StatusCode)}
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return engine.PageResult{Err: fmt.Errorf("invalid json")}
	}
	data := gjson.Parse(body)
	if data.Get("code").Int() != 200 {
		codeStr := data.Get("code").String()
		msg := data.Get("message").String()
		if engine.IsQuotaError(msg) || engine.IsQuotaError(codeStr) {
			return engine.PageResult{Quota: true}
		}
		return engine.PageResult{Err: fmt.Errorf("hunter api error: %s", msg)}
	}

	var out []*models.Asset
	for _, item := range data.Get("data.arr").Array() {
		ip := item.Get("ip").String()
		port := item.Get("port").Int()
		protocol := item.Get("protocol").String()
		// Hunter data.arr[] 为扁平结构：web_title / domain / country / city 均在顶层，
		// 无 web.* 嵌套、无 host 字段；中间件在 component[] 数组。
		title := item.Get("web_title").String()
		server := item.Get("component.0.name").String()
		country := item.Get("country").String()
		city := item.Get("city").String()
		domain := item.Get("domain").String()
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[%s] %s:%d (%s)", h.Name(), ip, port, title)).
			WithHost(domain).
			WithDomain(domain).
			WithIP(ip).
			WithPort(int(port)).
			WithProtocol(protocol).
			WithServer(server).
			WithCountry(country).
			WithCity(city).
			WithSource(h.Name()).
			WithTags("engine", "hunter").
			WithRaw("protocol", protocol).
			WithRaw("title", title).
			WithRaw("server", server).
			WithRaw("country", country).
			WithRaw("city", city)
		out = append(out, asset)
	}
	total := int(data.Get("data.total").Int())
	return engine.PageResult{Assets: out, Total: total, HasTotal: total > 0}
}
