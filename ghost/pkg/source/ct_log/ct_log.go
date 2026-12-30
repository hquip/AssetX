package ct_log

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

// CTLog 证书透明度日志查询（crt.sh）
type CTLog struct {
	*source.BaseSource
	client *req.Client
}

func NewCTLog() *CTLog {
	s := &CTLog{BaseSource: source.NewBaseSource("ct_log")}
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Ghost/1.0")
	return s
}

func (s *CTLog) Name() string                       { return s.BaseSource.Name() }
func (s *CTLog) Accepts() []string                  { return []string{"domain"} }
func (s *CTLog) NeedsKey() bool                     { return false }
func (s *CTLog) SetConfig(cfg map[string]any) error { return s.BaseSource.SetConfig(cfg) }

func (s *CTLog) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{} // 0 keeps all returned records.
	for _, opt := range opts {
		opt(cfg)
	}
	// Preserve the existing request sequence, but distinguish an unavailable
	// service from a successful empty response.
	urls := []string{
		fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", url.QueryEscape(target)),
		fmt.Sprintf("https://crt.sh/?q=%s&output=json", url.QueryEscape(target)),
	}
	var body string
	var lastStatus int
	var lastErr error
	for _, u := range urls {
		resp, err := s.client.R().SetContext(ctx).Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		lastStatus = resp.StatusCode
		if resp.StatusCode == 200 && gjson.Valid(resp.String()) && gjson.Parse(resp.String()).IsArray() {
			body = resp.String()
			break
		}
	}
	if body == "" {
		if lastErr != nil {
			return nil, fmt.Errorf("ct_log request: %w", lastErr)
		}
		if lastStatus != 200 {
			return nil, fmt.Errorf("ct_log HTTP status %d", lastStatus)
		}
		return nil, fmt.Errorf("ct_log invalid response: expected JSON array")
	}
	var assets []*models.Asset
	seen := make(map[string]bool)
	for _, item := range gjson.Parse(body).Array() {
		name := item.Get("name_value").String()
		issuer := item.Get("issuer_name").String()
		notBefore := item.Get("not_before").String()
		notAfter := item.Get("not_after").String()
		for _, raw := range splitLines(name) {
			d := core.NormalizeHostname(raw)
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			a := models.NewAsset().WithTitle(fmt.Sprintf("[CT] %s", d)).
				WithHost(d).WithDomain(d).WithSource(s.Name()).
				WithTags("ctlog", "cert").
				WithRaw("issuer", issuer).WithRaw("not_before", notBefore).WithRaw("not_after", notAfter)
			assets = append(assets, a)
			if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
				return assets, nil
			}
		}
	}
	return assets, nil
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i, c := range s {
		if c == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
