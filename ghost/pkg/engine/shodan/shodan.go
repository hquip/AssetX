package shodan

import (
	"context"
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
	defaultShodanURL = "https://api.shodan.io"
	defaultSize      = 100
)

// Shodan 实现 Shodan 引擎
type Shodan struct {
	*engine.BaseEngine
	client  *req.Client
	baseURL string
}

// NewShodan 创建 Shodan 引擎
func NewShodan() *Shodan {
	s := &Shodan{
		BaseEngine: engine.NewBaseEngine("shodan"),
		baseURL:    defaultShodanURL,
	}
	return s
}

// Name 返回引擎名称
func (s *Shodan) Name() string {
	return s.BaseEngine.Name()
}

// SetProxy 设置代理
func (s *Shodan) SetProxy(proxy string) {
	s.BaseEngine.SetProxy(proxy)
	s.buildClient()
}

// SetTimeout 设置超时
func (s *Shodan) SetTimeout(timeout time.Duration) {
	s.BaseEngine.SetTimeout(timeout)
	s.buildClient()
}

// SetKey 设置 API Key
func (s *Shodan) SetKey(key string) {
	s.BaseEngine.SetKey(key)
	s.buildClient()
}

// SetKeys 设置多个 API Key
func (s *Shodan) SetKeys(keys []string) {
	s.BaseEngine.SetKeys(keys)
	s.buildClient()
}

// buildClient 构建 HTTP 客户端
func (s *Shodan) buildClient() {
	c := req.C()
	c.SetTimeout(s.BaseEngine.Timeout())
	if s.BaseEngine.Proxy() != "" {
		c.SetProxyURL(s.BaseEngine.Proxy())
	}
	c.SetUserAgent(s.BaseEngine.UserAgent())
	s.client = c
}

// Search 执行搜索（委托统一分块采集器：并行分块 + key 接力 + 断点续传 + 去重）。
func (s *Shodan) Search(ctx context.Context, query string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if s.client == nil {
		s.buildClient()
	}
	cfg := &engine.SearchConfig{
		Size:     defaultSize,
		MaxTotal: 5000,
		Timeout:  s.BaseEngine.Timeout(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return engine.ChunkedSearch(ctx, query, s.BaseEngine.Keys(), s.fetchPage, engine.ChunkedConfig{
		Size:        100, // shodan host/search 每页固定 100
		MaxTotal:    cfg.MaxTotal,
		Concurrency: s.BaseEngine.Concurrency(),
		StateDir:    s.BaseEngine.StateDir(),
		Resume:      s.BaseEngine.Resume(),
		EngineName:  s.Name(),
	})
}

// fetchPage 拉取并解析 Shodan 第 page 页。
func (s *Shodan) fetchPage(ctx context.Context, query string, page, _ int, key string) engine.PageResult {
	resp, err := engine.DoWithRetry(ctx, nil, engine.RetryConfig{}, func() (*req.Response, error) {
		u, perr := url.Parse(s.baseURL + "/shodan/host/search")
		if perr != nil {
			return nil, fmt.Errorf("parse url: %w", perr)
		}
		q := u.Query()
		q.Set("key", key)
		q.Set("query", query)
		q.Set("page", strconv.Itoa(page))
		u.RawQuery = q.Encode()
		return s.client.R().SetContext(ctx).Get(u.String())
	})
	if err != nil {
		return engine.PageResult{Err: fmt.Errorf("request shodan: %w", err)}
	}
	if resp.StatusCode != 200 {
		// 401/403 key 失效、429 限速/额度 → 切 key。
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429 {
			return engine.PageResult{Quota: true}
		}
		return engine.PageResult{Err: fmt.Errorf("shodan api status %d", resp.StatusCode)}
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
		return engine.PageResult{Err: fmt.Errorf("shodan api error: %s", e)}
	}

	var out []*models.Asset
	for _, item := range data.Get("matches").Array() {
		ip := item.Get("ip_str").String()
		port := item.Get("port").Int()
		var hostname string
		if h := item.Get("hostnames").Array(); len(h) > 0 {
			hostname = h[0].String()
		}
		// Shodan banner 无顶层 title 字段；网页标题在 http.title 下。
		title := item.Get("http.title").String()
		product := item.Get("product").String()
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[%s] %s:%d (%s)", s.Name(), ip, port, title)).
			WithHost(hostname).WithIP(ip).
			WithSource(s.Name()).WithTags("engine", "shodan").
			WithRaw("port", strconv.Itoa(int(port))).
			WithRaw("title", title).WithRaw("product", product).
			WithRaw("country", item.Get("location.country_name").String()).
			WithRaw("os", item.Get("os").String())
		if port > 0 {
			asset.WithPort(int(port))
		}
		out = append(out, asset)
	}
	total := int(data.Get("total").Int())
	return engine.PageResult{Assets: out, Total: total, HasTotal: total > 0}
}
