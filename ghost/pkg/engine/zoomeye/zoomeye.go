package zoomeye

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
)

const (
	defaultZoomEyeURL = "https://api.zoomeye.org"
	defaultSize       = 100
)

// ZoomEye 实现 ZoomEye 引擎
type ZoomEye struct {
	*engine.BaseEngine
	client  *req.Client
	baseURL string
}

// NewZoomEye 创建 ZoomEye 引擎
func NewZoomEye() *ZoomEye {
	z := &ZoomEye{
		BaseEngine: engine.NewBaseEngine("zoomeye"),
		baseURL:    defaultZoomEyeURL,
	}
	return z
}

// Name 返回引擎名称
func (z *ZoomEye) Name() string {
	return z.BaseEngine.Name()
}

// SetProxy 设置代理
func (z *ZoomEye) SetProxy(proxy string) {
	z.BaseEngine.SetProxy(proxy)
	z.buildClient()
}

// SetTimeout 设置超时
func (z *ZoomEye) SetTimeout(timeout time.Duration) {
	z.BaseEngine.SetTimeout(timeout)
	z.buildClient()
}

// SetKey 设置 API Key
func (z *ZoomEye) SetKey(key string) {
	z.BaseEngine.SetKey(key)
	z.buildClient()
}

// SetKeys 设置多个 API Key
func (z *ZoomEye) SetKeys(keys []string) {
	z.BaseEngine.SetKeys(keys)
	z.buildClient()
}

// buildClient 构建 HTTP 客户端
func (z *ZoomEye) buildClient() {
	c := req.C()
	c.SetTimeout(z.BaseEngine.Timeout())
	if z.BaseEngine.Proxy() != "" {
		c.SetProxyURL(z.BaseEngine.Proxy())
	}
	c.SetUserAgent(z.BaseEngine.UserAgent())
	z.client = c
}

// Search 执行搜索（委托统一分块采集器：并行分块 + key 接力 + 断点续传 + 去重）。
func (z *ZoomEye) Search(ctx context.Context, query string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if z.client == nil {
		z.buildClient()
	}
	cfg := &engine.SearchConfig{
		Size:     defaultSize,
		MaxTotal: 5000,
		Timeout:  z.BaseEngine.Timeout(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return engine.ChunkedSearch(ctx, query, z.BaseEngine.Keys(), z.fetchPage, engine.ChunkedConfig{
		Size:        20, // ZoomEye host/search 每页约 20 条（按 total 切页才能拉全）
		MaxTotal:    cfg.MaxTotal,
		Concurrency: z.BaseEngine.Concurrency(),
		StateDir:    z.BaseEngine.StateDir(),
		Resume:      z.BaseEngine.Resume(),
		EngineName:  z.Name(),
	})
}

// fetchPage 拉取并解析 ZoomEye 第 page 页（API-KEY 请求头鉴权）。
func (z *ZoomEye) fetchPage(ctx context.Context, query string, page, _ int, key string) engine.PageResult {
	resp, err := engine.DoWithRetry(ctx, nil, engine.RetryConfig{}, func() (*req.Response, error) {
		u, perr := url.Parse(z.baseURL + "/host/search")
		if perr != nil {
			return nil, fmt.Errorf("parse url: %w", perr)
		}
		q := u.Query()
		q.Set("query", query)
		q.Set("page", strconv.Itoa(page))
		u.RawQuery = q.Encode()
		return z.client.R().SetContext(ctx).SetHeader("API-KEY", key).Get(u.String())
	})
	if err != nil {
		return engine.PageResult{Err: fmt.Errorf("request zoomeye: %w", err)}
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429 {
			return engine.PageResult{Quota: true}
		}
		return engine.PageResult{Err: fmt.Errorf("zoomeye api status %d", resp.StatusCode)}
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return engine.PageResult{Err: fmt.Errorf("invalid json")}
	}
	data := gjson.Parse(body)
	if e := data.Get("error").String(); e != "" {
		if engine.IsQuotaError(e) {
			return engine.PageResult{Quota: true}
		}
		return engine.PageResult{Err: fmt.Errorf("zoomeye api error: %s", e)}
	}

	var out []*models.Asset
	for _, item := range data.Get("matches").Array() {
		ip := item.Get("ip").String()
		port := item.Get("portinfo.port").Int()
		var hostname string
		if h := item.Get("domains").Array(); len(h) > 0 {
			hostname = h[0].String()
		}
		title := item.Get("geoinfo.title").String()
		service := item.Get("portinfo.service").String()
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[%s] %s:%d (%s)", z.Name(), ip, port, title)).
			WithHost(hostname).WithIP(ip).
			WithSource(z.Name()).WithTags("engine", "zoomeye").
			WithRaw("port", strconv.Itoa(int(port))).
			WithRaw("title", title).WithRaw("service", service).
			WithRaw("country", item.Get("geoinfo.country.names.en").String()).
			WithRaw("city", item.Get("geoinfo.city.names.en").String())
		if port > 0 {
			asset.WithPort(int(port))
		}
		out = append(out, asset)
	}
	total := int(data.Get("total").Int())
	return engine.PageResult{Assets: out, Total: total, HasTotal: total > 0}
}
