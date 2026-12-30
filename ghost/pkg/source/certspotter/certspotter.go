package certspotter

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

type CertSpotter struct {
	*source.BaseSource
	client *req.Client
}

func NewCertSpotter() *CertSpotter {
	s := &CertSpotter{BaseSource: source.NewBaseSource("certspotter")}
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Ghost/1.0")
	return s
}

func (s *CertSpotter) Name() string                       { return s.BaseSource.Name() }
func (s *CertSpotter) Accepts() []string                  { return []string{"domain"} }
func (s *CertSpotter) NeedsKey() bool                     { return false }
func (s *CertSpotter) SetConfig(cfg map[string]any) error { return s.BaseSource.SetConfig(cfg) }

func (s *CertSpotter) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{} // 0 keeps all returned records.
	for _, opt := range opts {
		opt(cfg)
	}
	seen := make(map[string]bool)
	var assets []*models.Asset
	after := ""
	cursors := make(map[string]bool)
	// The documented end condition is an empty array, not a page size.
	// IDs are opaque: require cursor progress instead of a fixed page cap.
	for {
		if ctx.Err() != nil {
			return assets, fmt.Errorf("certspotter response interrupted: %w", ctx.Err())
		}
		// 与 ct_log 一致：对 target 做 query 转义，避免特殊字符破坏 URL。
		u := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", url.QueryEscape(target))
		if after != "" {
			u += "&after=" + url.QueryEscape(after)
		}
		resp, err := s.client.R().SetContext(ctx).Get(u)
		if err != nil {
			return assets, fmt.Errorf("certspotter request: %w", err)
		}
		if resp.StatusCode != 200 {
			return assets, fmt.Errorf("certspotter HTTP status %d", resp.StatusCode)
		}
		if !gjson.Valid(resp.String()) || !gjson.Parse(resp.String()).IsArray() {
			return assets, fmt.Errorf("certspotter invalid response: expected JSON array")
		}
		items := gjson.Parse(resp.String()).Array()
		if len(items) == 0 {
			break // 翻完了
		}
		next := items[len(items)-1].Get("id").String()
		if next == "" || next == after || cursors[next] {
			return assets, fmt.Errorf("certspotter pagination cursor did not advance")
		}
		for _, item := range items {
			for _, name := range item.Get("dns_names").Array() {
				host := core.NormalizeHostname(name.String())
				if host == "" || seen[host] {
					continue
				}
				seen[host] = true
				a := models.NewAsset().WithTitle(fmt.Sprintf("[CertSpotter] %s", host)).
					WithHost(host).WithDomain(host).WithSource(s.Name()).WithTags("ctlog", "certspotter")
				assets = append(assets, a)
				if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
					return assets, nil
				}
			}
		}
		cursors[next] = true
		after = next
	}
	return assets, nil
}
