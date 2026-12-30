// Package grayhatwarfare GrayHatWarfare —— 搜索公开的 S3/OSS/Azure 桶及其中的文件。
// API: GET https://buckets.grayhatwarfare.com/api/v2/buckets?keywords=<kw>
//
//	GET .../api/v2/files?keywords=<kw>        Header: Authorization: Bearer <key>
//
// 返回 {buckets:[...]} / {files:[...]}（部分版本包在 data 里）。免费额度有限。
package grayhatwarfare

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

const grayhatBase = "https://buckets.grayhatwarfare.com/api/v2"

// GrayHatWarfare 实现 GrayHatWarfare 数据源。
type GrayHatWarfare struct {
	*source.BaseSource
	client *req.Client
}

// NewGrayHatWarfare 创建 GrayHatWarfare 源。
func NewGrayHatWarfare() *GrayHatWarfare {
	return &GrayHatWarfare{
		BaseSource: source.NewBaseSource("grayhatwarfare"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *GrayHatWarfare) Name() string      { return s.BaseSource.Name() }
func (s *GrayHatWarfare) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *GrayHatWarfare) NeedsKey() bool    { return true }

// Search 按关键词搜公开桶 + 桶内文件。
func (s *GrayHatWarfare) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 500}
	for _, opt := range opts {
		opt(cfg)
	}
	kw := strings.TrimSpace(target)
	if kw == "" {
		return nil, nil
	}
	key := s.BaseSource.Key()
	if key == "" {
		return nil, fmt.Errorf("grayhatwarfare needs api key")
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	add := func(name, url, tag string) bool {
		if name == "" && url == "" {
			return true
		}
		k := tag + "|" + name + "|" + url
		if _, ok := seen[k]; ok {
			return true
		}
		seen[k] = struct{}{}
		a := models.NewAsset().
			WithTitle("["+tag+"] "+name).
			WithSource(s.Name()).WithTags("grayhatwarfare", tag)
		if url != "" {
			a = a.WithURL(url)
		}
		out = append(out, a)
		return cfg.MaxAssets <= 0 || len(out) < cfg.MaxAssets
	}

	headers := map[string]string{"Authorization": "Bearer " + key, "Accept": "application/json"}
	params := map[string]string{"keywords": kw, "limit": "100"}

	// 1) 公开桶
	resp, err := s.client.R().SetContext(ctx).SetHeaders(headers).SetQueryParams(params).Get(grayhatBase + "/buckets")
	if err == nil && (resp.StatusCode == 401 || resp.StatusCode == 403) {
		return nil, fmt.Errorf("grayhatwarfare http %d (key bad)", resp.StatusCode)
	}
	if err == nil && resp.StatusCode == 200 && gjson.Valid(resp.String()) {
		d := gjson.Parse(resp.String())
		for _, b := range append(d.Get("buckets").Array(), d.Get("data").Array()...) {
			if !add(firstGH(b, "bucket", "name", "id"), b.Get("url").String(), "bucket") {
				return out, nil
			}
		}
	}

	// 2) 公开文件
	if resp2, err2 := s.client.R().SetContext(ctx).SetHeaders(headers).SetQueryParams(params).Get(grayhatBase + "/files"); err2 == nil && resp2.StatusCode == 200 && gjson.Valid(resp2.String()) {
		d := gjson.Parse(resp2.String())
		for _, f := range append(d.Get("files").Array(), d.Get("data").Array()...) {
			if !add(firstGH(f, "filename", "fullPath", "name"), f.Get("url").String(), "file") {
				return out, nil
			}
		}
	}
	return out, nil
}

func firstGH(it gjson.Result, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(it.Get(k).String()); v != "" {
			return v
		}
	}
	return ""
}
