package quake

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const (
	defaultQuakeURL = "https://quake.360.net/api/v3/search/quake_service"
	defaultSize     = 100
)

// Quake 实现 Quake 引擎
type Quake struct {
	*engine.BaseEngine
	client  *req.Client
	baseURL string
}

// NewQuake 创建 Quake 引擎
func NewQuake() *Quake {
	q := &Quake{
		BaseEngine: engine.NewBaseEngine("quake"),
		baseURL:    defaultQuakeURL,
	}
	return q
}

// Name 返回引擎名称
func (q *Quake) Name() string {
	return q.BaseEngine.Name()
}

// SetProxy 设置代理
func (q *Quake) SetProxy(proxy string) {
	q.BaseEngine.SetProxy(proxy)
	q.buildClient()
}

// SetTimeout 设置超时
func (q *Quake) SetTimeout(timeout time.Duration) {
	q.BaseEngine.SetTimeout(timeout)
	q.buildClient()
}

// SetKey 设置 API Key
func (q *Quake) SetKey(key string) {
	q.BaseEngine.SetKey(key)
	q.buildClient()
}

// SetKeys 设置多个 API Key
func (q *Quake) SetKeys(keys []string) {
	q.BaseEngine.SetKeys(keys)
	q.buildClient()
}

// buildClient 构建 HTTP 客户端
func (q *Quake) buildClient() {
	c := req.C()
	c.SetTimeout(q.BaseEngine.Timeout())
	if q.BaseEngine.Proxy() != "" {
		c.SetProxyURL(q.BaseEngine.Proxy())
	}
	c.SetUserAgent(q.BaseEngine.UserAgent())
	q.client = c
}

// Search 执行搜索（委托统一分块采集器：并行分块 + key 接力 + 断点续传 + 去重）。
func (q *Quake) Search(ctx context.Context, query string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if q.client == nil {
		q.buildClient()
	}
	cfg := &engine.SearchConfig{
		Size:     defaultSize,
		MaxTotal: 5000,
		Timeout:  q.BaseEngine.Timeout(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return engine.ChunkedSearch(ctx, query, q.BaseEngine.Keys(), q.fetchPage, engine.ChunkedConfig{
		Size:        cfg.Size,
		MaxTotal:    cfg.MaxTotal,
		Concurrency: q.BaseEngine.Concurrency(),
		StateDir:    q.BaseEngine.StateDir(),
		Resume:      q.BaseEngine.Resume(),
		EngineName:  q.Name(),
	})
}

// fetchPage 拉取并解析 Quake 第 page 页（Quake 用 start 偏移分页，这里按 page 换算）。
func (q *Quake) fetchPage(ctx context.Context, query string, page, size int, key string) engine.PageResult {
	start := (page - 1) * size
	payload := map[string]any{
		"query": query,
		"start": start,
		"size":  size,
	}
	resp, err := engine.DoWithRetry(ctx, nil, engine.RetryConfig{}, func() (*req.Response, error) {
		return q.client.R().
			SetContext(ctx).
			SetHeader("Content-Type", "application/json").
			SetHeader("X-QuakeToken", key).
			SetBodyJsonMarshal(payload).
			Post(q.baseURL)
	})
	if err != nil {
		return engine.PageResult{Err: fmt.Errorf("request quake: %w", err)}
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429 {
			return engine.PageResult{Quota: true} // key 失效/限速 → 切下一个 key
		}
		return engine.PageResult{Err: fmt.Errorf("quake api status %d", resp.StatusCode)}
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return engine.PageResult{Err: fmt.Errorf("invalid json")}
	}
	// Quake 成功 code 为数字 0；失败 code 可能是字符串（如 "q3005" 积分不足），用 String() 判定。
	data := gjson.Parse(body)
	if data.Get("code").String() != "0" {
		codeStr := data.Get("code").String()
		msg := data.Get("message").String()
		if engine.IsQuotaError(msg) || engine.IsQuotaError(codeStr) {
			return engine.PageResult{Quota: true}
		}
		return engine.PageResult{Err: fmt.Errorf("quake api error: %s", msg)}
	}

	var out []*models.Asset
	for _, item := range data.Get("data").Array() {
		ip := item.Get("ip").String()
		// Quake v3 quake_service：port 在顶层 item.port，不在 service.port。
		port := item.Get("port").Int()
		// 标题在 service.http.title（service.title 路径不存在，会恒空）。
		title := item.Get("service.http.title").String()
		// service.name 是服务类型（http/ssh/...），不是主机名；主机名取顶层 domain，缺失回退 ip。
		host := item.Get("domain").String()
		if host == "" {
			host = ip
		}
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[%s] %s:%d (%s)", q.Name(), ip, port, title)).
			WithHost(host).
			WithIP(ip).
			WithSource(q.Name()).
			WithTags("engine", "quake").
			WithRaw("port", strconv.Itoa(int(port))).
			WithRaw("title", title).
			WithRaw("service", item.Get("service.name").String()).
			WithRaw("country", item.Get("location.country_cn").String()).
			WithRaw("province", item.Get("location.province_cn").String())
		if port > 0 {
			asset.WithPort(int(port)) // 补 Port 字段，使 ip:port 去重更准
		}
		out = append(out, asset)
	}
	total := int(data.Get("meta.pagination.total").Int())
	return engine.PageResult{Assets: out, Total: total, HasTotal: total > 0}
}
