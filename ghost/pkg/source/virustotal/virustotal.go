package virustotal

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const (
	defaultVirusTotalURL = "https://www.virustotal.com/vtapi/v2"
)

// VirusTotal 实现 VirusTotal 威胁情报
type VirusTotal struct {
	*source.BaseSource
	client  *req.Client
	baseURL string
}

// NewVirusTotal 创建 VirusTotal
func NewVirusTotal() *VirusTotal {
	v := &VirusTotal{
		BaseSource: source.NewBaseSource("virustotal"),
		baseURL:    defaultVirusTotalURL,
	}
	v.buildClient()
	return v
}

// Name 返回名称
func (v *VirusTotal) Name() string {
	return v.BaseSource.Name()
}

// Accepts 接受的输入类型
func (v *VirusTotal) Accepts() []string {
	return []string{"ip", "domain", "hash", "url"}
}

// NeedsKey 是否需要 API Key
func (v *VirusTotal) NeedsKey() bool {
	return true
}

// SetKey 设置 API Key
func (v *VirusTotal) SetKey(key string) {
	v.BaseSource.SetKey(key)
	v.buildClient()
}

// SetConfig 设置配置
func (v *VirusTotal) SetConfig(cfg map[string]any) error {
	_ = v.BaseSource.SetConfig(cfg)
	v.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (v *VirusTotal) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if v.BaseSource.Key() != "" {
		c.SetCommonHeader("x-apikey", v.BaseSource.Key())
	}
	v.client = c
}

// Search 执行搜索
func (v *VirusTotal) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	if v.client == nil {
		v.buildClient()
	}
	cfg := &source.SearchConfig{
		MaxAssets: 0,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	var allAssets []*models.Asset
	// IP 报告
	if isIP(target) {
		if assets, err := v.queryIP(ctx, target); err == nil {
			allAssets = append(allAssets, assets...)
		}
	}
	// 域名报告
	if isDomain(target) {
		if assets, err := v.queryDomain(ctx, target); err == nil {
			allAssets = append(allAssets, assets...)
		}
	}
	// 哈希报告
	if isHash(target) {
		if assets, err := v.queryHash(ctx, target); err == nil {
			allAssets = append(allAssets, assets...)
		}
	}
	// URL 报告
	if isURL(target) {
		if assets, err := v.queryURL(ctx, target); err == nil {
			allAssets = append(allAssets, assets...)
		}
	}

	if cfg.MaxAssets > 0 && len(allAssets) > cfg.MaxAssets {
		allAssets = allAssets[:cfg.MaxAssets]
	}
	return allAssets, nil
}

// queryIP 查询 IP 报告。
// VT v2 的 ip-address/report 没有顶层 positives/total（那是 file/url report 的字段）；
// 真正有价值的是 resolutions（该 IP 历史解析过的域名，即 passive DNS）。
func (v *VirusTotal) queryIP(ctx context.Context, ip string) ([]*models.Asset, error) {
	resp, err := v.client.R().SetContext(ctx).
		SetQueryParam("apikey", v.BaseSource.Key()).
		SetQueryParam("ip", ip).
		Get(v.baseURL + "/ip-address/report")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("virustotal ip status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	var out []*models.Asset
	// resolutions[].hostname：曾解析到该 IP 的域名。
	for _, r := range data.Get("resolutions").Array() {
		host := normalizeHost(r.Get("hostname").String())
		if host == "" {
			continue
		}
		out = append(out, models.NewAsset().
			WithDomain(host).
			WithHost(host).
			WithIP(ip).
			WithSource(v.Name()).
			WithTags("pdns", "virustotal").
			WithRaw("last_resolved", r.Get("last_resolved").String()))
	}
	return out, nil
}

// queryDomain 查询域名报告。
// VT v2 的 domain/report 返回 subdomains（子域）与 resolutions（历史解析 IP，passive DNS），
// 而非顶层 positives/total；此前解析后者恒空，且 isDomain 恒 false 使本函数从不执行。
func (v *VirusTotal) queryDomain(ctx context.Context, domain string) ([]*models.Asset, error) {
	resp, err := v.client.R().SetContext(ctx).
		SetQueryParam("apikey", v.BaseSource.Key()).
		SetQueryParam("domain", domain).
		Get(v.baseURL + "/domain/report")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("virustotal domain status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	var out []*models.Asset
	// subdomains[]：子域名列表。
	for _, s := range data.Get("subdomains").Array() {
		sub := normalizeHost(s.String())
		if sub == "" {
			continue
		}
		out = append(out, models.NewAsset().
			WithDomain(sub).
			WithHost(sub).
			WithSource(v.Name()).
			WithTags("subdomain", "virustotal"))
	}
	// resolutions[].ip_address：该域名历史解析到的 IP（passive DNS）。
	for _, r := range data.Get("resolutions").Array() {
		ip := r.Get("ip_address").String()
		if ip == "" {
			continue
		}
		out = append(out, models.NewAsset().
			WithDomain(normalizeHost(domain)).
			WithHost(normalizeHost(domain)).
			WithIP(ip).
			WithSource(v.Name()).
			WithTags("pdns", "virustotal").
			WithRaw("last_resolved", r.Get("last_resolved").String()))
	}
	return out, nil
}

// normalizeHost 主机名归一化：小写 + 去首尾空白与尾部根点 + 剥通配符前缀。
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	return strings.TrimRight(h, ".")
}

// queryHash 查询哈希报告
func (v *VirusTotal) queryHash(ctx context.Context, hash string) ([]*models.Asset, error) {
	u := fmt.Sprintf("%s/file/report?apikey=%s&resource=%s", v.baseURL, v.BaseSource.Key(), hash)
	resp, err := v.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("virustotal hash status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	positives := data.Get("positives").Int()
	total := data.Get("total").Int()
	if positives > 0 {
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[VirusTotal] %s (%d/%d)", hash, positives, total)).
			WithSource(v.Name()).
			WithTags("malicious", "hash", "virustotal").
			WithRaw("hash", hash).
			WithRaw("positives", fmt.Sprintf("%d", positives)).
			WithRaw("total", fmt.Sprintf("%d", total)).
			WithRaw("scan_date", data.Get("scan_date").String()).
			WithRaw("permalink", data.Get("permalink").String())
		return []*models.Asset{asset}, nil
	}
	return nil, nil
}

// queryURL 查询 URL 报告
func (v *VirusTotal) queryURL(ctx context.Context, urlString string) ([]*models.Asset, error) {
	// VT v2 的 url/report 接受明文 URL 作为 resource；用 SetQueryParam 让 req
	// 统一做百分号转义，避免原始 URL 里的 ?/&/= 破坏 query string（此前 base64Encode
	// 是空实现，直接拼接会导致请求参数错乱）。
	resp, err := v.client.R().SetContext(ctx).
		SetQueryParam("apikey", v.BaseSource.Key()).
		SetQueryParam("resource", urlString).
		Get(v.baseURL + "/url/report")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("virustotal url status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	positives := data.Get("positives").Int()
	total := data.Get("total").Int()
	if positives > 0 {
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[VirusTotal] %s (%d/%d)", urlString, positives, total)).
			WithURL(urlString).
			WithSource(v.Name()).
			WithTags("malicious", "url", "virustotal").
			WithRaw("url", urlString).
			WithRaw("positives", fmt.Sprintf("%d", positives)).
			WithRaw("total", fmt.Sprintf("%d", total)).
			WithRaw("scan_date", data.Get("scan_date").String()).
			WithRaw("permalink", data.Get("permalink").String())
		return []*models.Asset{asset}, nil
	}
	return nil, nil
}

// 辅助函数
func isIP(s string) bool {
	return net.ParseIP(s) != nil
}

func isDomain(s string) bool {
	// 域名：非 IP、非哈希、非 URL，且含点（排除裸词/公司名）。
	return !isIP(s) && !isHash(s) && !isURL(s) && strings.Contains(s, ".")
}

func isHash(s string) bool {
	// 32/40/64 位十六进制（MD5/SHA1/SHA256）。此前只判长度，
	// 会把恰好等长的普通字符串误判为哈希，这里补上十六进制校验。
	if len(s) != 32 && len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}
