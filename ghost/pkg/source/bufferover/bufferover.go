// Package bufferover bufferover.run —— 从 TLS 证书 + DNS 数据集反查子域/IP。
// API: GET https://tls.bufferover.run/dns?q=.<domain>   Header(可选): x-api-key: <key>
// 返回 {Results:["ip,,,host", ...]}，部分账户用 {FDNS_A, RDNS}。
package bufferover

import (
	"context"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const bufferoverBase = "https://tls.bufferover.run/dns"

// Bufferover 实现 bufferover.run 数据源。
type Bufferover struct {
	*source.BaseSource
	client *req.Client
}

// NewBufferover 创建 Bufferover 源。
func NewBufferover() *Bufferover {
	return &Bufferover{
		BaseSource: source.NewBaseSource("bufferover"),
		client:     source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)"),
	}
}

func (s *Bufferover) Name() string      { return s.BaseSource.Name() }
func (s *Bufferover) Accepts() []string { return []string{"domain"} }
func (s *Bufferover) NeedsKey() bool    { return false }

// Search 查询域名的子域/IP（TLS 证书 + 被动 DNS）。
func (s *Bufferover) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	r := s.client.R().SetContext(ctx).SetQueryParam("q", "."+domain)
	if key := s.BaseSource.Key(); key != "" {
		r = r.SetHeader("x-api-key", key)
	}
	resp, err := r.Get(bufferoverBase)
	if err != nil || resp.StatusCode != 200 || !gjson.Valid(resp.String()) {
		return nil, nil
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	add := func(ip, host string) bool {
		host = strings.ToLower(strings.TrimSpace(host))
		host = strings.TrimPrefix(host, "*.") // 剥通配符前缀，与 ct_log 归一化一致，保证跨源去重命中
		host = strings.TrimRight(host, ".")
		ip = strings.TrimSpace(ip)
		if host == "" && ip == "" {
			return true
		}
		k := ip + "|" + host
		if _, ok := seen[k]; ok {
			return true
		}
		seen[k] = struct{}{}
		a := models.NewAsset().WithSource(s.Name()).WithTags("bufferover", "subdomain")
		if host != "" {
			a = a.WithDomain(host).WithHost(host)
		}
		if ip != "" {
			a = a.WithIP(ip)
		}
		out = append(out, a)
		return cfg.MaxAssets <= 0 || len(out) < cfg.MaxAssets
	}

	data := gjson.Parse(resp.String())
	// 新版 tls.bufferover.run：Results 每行形如 "ip,,,host"，host 在末段。
	for _, row := range data.Get("Results").Array() {
		parts := strings.Split(row.String(), ",")
		if len(parts) == 0 {
			continue
		}
		ip := strings.TrimSpace(parts[0])
		host := strings.TrimSpace(parts[len(parts)-1])
		if !add(ip, host) {
			return out, nil
		}
	}
	// 兼容老字段 FDNS_A / RDNS："ip,host"
	for _, key := range []string{"FDNS_A", "RDNS"} {
		for _, row := range data.Get(key).Array() {
			parts := strings.SplitN(row.String(), ",", 2)
			ip, host := "", ""
			if len(parts) == 2 {
				ip, host = parts[0], parts[1]
			} else {
				host = parts[0]
			}
			if !add(ip, host) {
				return out, nil
			}
		}
	}
	return out, nil
}
