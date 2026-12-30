package dnsdumpster

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

// DNSDumpster 实现 DNS Dumpster 域名枚举
type DNSDumpster struct {
	*source.BaseSource
	client *req.Client
}

// NewDNSDumpster 创建 DNSDumpster
func NewDNSDumpster() *DNSDumpster {
	d := &DNSDumpster{
		BaseSource: source.NewBaseSource("dnsdumpster"),
	}
	d.buildClient()
	return d
}

// Name 返回名称
func (d *DNSDumpster) Name() string {
	return d.BaseSource.Name()
}

// Accepts 接受的输入类型
func (d *DNSDumpster) Accepts() []string {
	return []string{"domain"}
}

// NeedsKey 是否需要 API Key
func (d *DNSDumpster) NeedsKey() bool {
	return true
}

// SetKey 设置 API Key
func (d *DNSDumpster) SetKey(key string) {
	d.BaseSource.SetKey(key)
	d.buildClient()
}

// SetConfig 设置配置
func (d *DNSDumpster) SetConfig(cfg map[string]any) error {
	_ = d.BaseSource.SetConfig(cfg)
	d.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (d *DNSDumpster) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if d.BaseSource.Key() != "" {
		c.SetCommonHeader("X-API-Key", d.BaseSource.Key())
	}
	d.client = c
}

// Search 执行搜索
func (d *DNSDumpster) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{
		MaxAssets: 100,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	if d.BaseSource.Key() == "" {
		return nil, fmt.Errorf("dnsdumpster needs api key")
	}
	// 新版公开 API：https://api.dnsdumpster.com/domain/{domain}
	// 閴存潈澶?X-API-Key 宸插湪 buildClient 璁剧疆
	u := fmt.Sprintf("https://api.dnsdumpster.com/domain/%s", url.PathEscape(target))
	resp, err := d.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, fmt.Errorf("request dnsdumpster: %w", err)
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, fmt.Errorf("dnsdumpster api unauthorized: %d", resp.StatusCode)
	}
	if resp.StatusCode == 404 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("dnsdumpster api status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	var allAssets []*models.Asset
	// 归一化目标域名，作为 Domain 字段统一大小写/去尾点。
	normTarget := strings.TrimRight(strings.ToLower(strings.TrimSpace(target)), ".")
	// a / ns / mx / cname 记录（txt 单独处理：其值不是主机名）。
	for _, k := range []string{"a", "ns", "mx", "cname"} {
		for _, item := range data.Get(k).Array() {
			host := strings.ToLower(strings.TrimSpace(item.Get("host").String()))
			host = strings.TrimRight(strings.TrimPrefix(host, "*."), ".")
			ip := item.Get("ips.0.ip").String()
			// host 为空时不再用 IP 兜底填 Host（IP 塞进主机名字段会污染 Asset.Key）；
			// 只要有 IP 就保留成一条纯 IP 资产。
			if host == "" && ip == "" {
				continue
			}
			asset := models.NewAsset().
				WithTitle(fmt.Sprintf("[DNSDumpster] %s %s", k, host)).
				WithDomain(normTarget).WithIP(ip).
				WithSource(d.Name()).
				WithTags("dnsdumpster", "dns:"+k).
				WithRaw("record", k).
				WithRaw("ip", ip)
			if host != "" {
				asset.WithHost(host)
			}
			allAssets = append(allAssets, asset)
		}
	}
	// txt 记录：值是 SPF/DKIM 等文本，不是主机名。多条 TXT 聚合成一条域级资产，
	// 避免各条只 WithDomain(normTarget) 导致 Key 相同而塌缩、Raw["txt"] 互相覆盖。
	var txtVals []string
	for _, item := range data.Get("txt").Array() {
		val := strings.TrimSpace(item.String())
		if val == "" {
			val = strings.TrimSpace(item.Get("host").String())
		}
		if val == "" {
			continue
		}
		txtVals = append(txtVals, val)
	}
	if len(txtVals) > 0 {
		txtAsset := models.NewAsset().
			WithTitle(fmt.Sprintf("[DNSDumpster] txt %s (%d)", normTarget, len(txtVals))).
			WithDomain(normTarget).WithSource(d.Name()).
			WithTags("dnsdumpster", "dns:txt").
			WithRaw("record", "txt").
			WithRaw("txt_count", fmt.Sprintf("%d", len(txtVals)))
		for i, v := range txtVals {
			txtAsset.WithRaw(fmt.Sprintf("txt_%d", i), v)
		}
		allAssets = append(allAssets, txtAsset)
	}

	if len(allAssets) > cfg.MaxAssets {
		allAssets = allAssets[:cfg.MaxAssets]
	}
	return allAssets, nil
}
