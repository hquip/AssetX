package fofa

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
	defaultBaseURL = "https://fofa.info"
	defaultSize    = 100
)

// FOFA 实现 FOFA 引擎
type FOFA struct {
	*engine.BaseEngine
	client  *req.Client
	baseURL string
}

// NewFOFA 创建 FOFA 引擎
func NewFOFA() *FOFA {
	f := &FOFA{
		BaseEngine: engine.NewBaseEngine("fofa"),
		baseURL:    defaultBaseURL,
	}
	return f
}

// Name 返回引擎名称
func (f *FOFA) Name() string {
	return f.BaseEngine.Name()
}

// SetProxy 设置代理
func (f *FOFA) SetProxy(proxy string) {
	f.BaseEngine.SetProxy(proxy)
	f.buildClient()
}

// SetTimeout 设置超时
func (f *FOFA) SetTimeout(timeout time.Duration) {
	f.BaseEngine.SetTimeout(timeout)
	f.buildClient()
}

// SetKey 设置 API Key
func (f *FOFA) SetKey(key string) {
	f.BaseEngine.SetKey(key)
	f.buildClient()
}

// SetKeys 设置多个 API Key
func (f *FOFA) SetKeys(keys []string) {
	f.BaseEngine.SetKeys(keys)
	f.buildClient()
}

// buildClient 构建 HTTP 客户端
func (f *FOFA) buildClient() {
	c := req.C()
	c.SetTimeout(f.BaseEngine.Timeout())
	if f.BaseEngine.Proxy() != "" {
		c.SetProxyURL(f.BaseEngine.Proxy())
	}
	c.SetUserAgent(f.BaseEngine.UserAgent())
	f.client = c
}

// Search 执行搜索（委托统一分块采集器：并行分块 + key 接力 + 断点续传 + 去重）。
func (f *FOFA) Search(ctx context.Context, query string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if f.client == nil {
		f.buildClient()
	}
	cfg := &engine.SearchConfig{
		Size:     defaultSize,
		MaxTotal: 5000,
		Timeout:  f.BaseEngine.Timeout(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	return engine.ChunkedSearch(ctx, query, f.BaseEngine.Keys(), f.fetchPage, engine.ChunkedConfig{
		Size:        cfg.Size,
		MaxTotal:    cfg.MaxTotal,
		Concurrency: f.BaseEngine.Concurrency(),
		StateDir:    f.BaseEngine.StateDir(),
		Resume:      f.BaseEngine.Resume(),
		EngineName:  f.Name(),
	})
}

// fetchPage 拉取并解析 FOFA 第 page 页（供 ChunkedSearch 调度）。
// DoWithRetry 传 nil：只做 HTTP 层退避重试，不动全局 keyIdx（key 由上层 keyPool 管理）。
func (f *FOFA) fetchPage(ctx context.Context, query string, page, size int, key string) engine.PageResult {
	resp, err := engine.DoWithRetry(ctx, nil, engine.RetryConfig{}, func() (*req.Response, error) {
		u, perr := url.Parse(f.baseURL + "/api/v1/search/all")
		if perr != nil {
			return nil, fmt.Errorf("parse url: %w", perr)
		}
		q := u.Query()
		q.Set("key", key)
		q.Set("qbase64", base64Encode(query))
		q.Set("size", strconv.Itoa(size))
		q.Set("page", strconv.Itoa(page))
		q.Set("fields", "host,ip,port,title,domain,country,as_org,server,protocol")
		u.RawQuery = q.Encode()
		return f.client.R().
			SetContext(ctx).
			SetHeader("Accept", "application/json").
			Get(u.String())
	})
	if err != nil {
		return engine.PageResult{Err: fmt.Errorf("request fofa: %w", err)}
	}
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429 {
			return engine.PageResult{Quota: true} // key 失效/限速 → 切下一个 key
		}
		return engine.PageResult{Err: fmt.Errorf("fofa api status %d", resp.StatusCode)}
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return engine.PageResult{Err: fmt.Errorf("invalid json")}
	}
	data := gjson.Parse(body)
	if data.Get("error").Bool() {
		errmsg := data.Get("errmsg").String()
		if engine.IsQuotaError(errmsg) {
			return engine.PageResult{Quota: true}
		}
		return engine.PageResult{Err: fmt.Errorf("fofa api error: %s", errmsg)}
	}

	var out []*models.Asset
	// FOFA 带 fields 参数时 results 是 [[]string]，字段顺序与 fields 一致：
	//   host, ip, port, title, domain, country, as_org, server, protocol
	for _, item := range data.Get("results").Array() {
		row := item.Array()
		if len(row) < 9 {
			continue
		}
		asset := models.NewAsset().
			WithHost(row[0].String()).
			WithIP(row[1].String()).
			WithTitle(row[3].String()).
			WithDomain(row[4].String()).
			WithProtocol(row[8].String()).
			WithSource(f.Name()).
			WithTags("engine", "fofa").
			WithRaw("country", row[5].String()).
			WithRaw("as_org", row[6].String()).
			WithRaw("server", row[7].String()).
			WithRaw("protocol", row[8].String())
		if port, perr := strconv.Atoi(row[2].String()); perr == nil && port > 0 {
			asset.WithPort(port)
		}
		out = append(out, asset)
	}
	total := int(data.Get("size").Int()) // FOFA 命中总数在 size 字段
	return engine.PageResult{Assets: out, Total: total, HasTotal: total > 0}
}

// base64Encode 标准 base64 编码
func base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}
