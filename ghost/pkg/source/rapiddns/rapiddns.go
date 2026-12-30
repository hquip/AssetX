package rapiddns

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

type RapidDNS struct {
	*source.BaseSource
	client *req.Client
}

func NewRapidDNS() *RapidDNS {
	s := &RapidDNS{BaseSource: source.NewBaseSource("rapiddns")}
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0")
	return s
}

func (s *RapidDNS) Name() string                       { return s.BaseSource.Name() }
func (s *RapidDNS) Accepts() []string                  { return []string{"domain"} }
func (s *RapidDNS) NeedsKey() bool                     { return false }
func (s *RapidDNS) SetConfig(cfg map[string]any) error { return s.BaseSource.SetConfig(cfg) }

func (s *RapidDNS) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	u := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", target)
	resp, err := s.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, fmt.Errorf("rapiddns: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("rapiddns HTTP status %d", resp.StatusCode)
	}
	// 解析 HTML 表格中的子域名
	re := regexp.MustCompile(`<td>([a-zA-Z0-9.\-]+\.` + regexp.QuoteMeta(target) + `)</td>`)
	matches := re.FindAllStringSubmatch(resp.String(), -1)
	seen := make(map[string]bool)
	var assets []*models.Asset
	for _, m := range matches {
		host := m[1]
		if seen[host] {
			continue
		}
		seen[host] = true
		a := models.NewAsset().WithTitle(fmt.Sprintf("[RapidDNS] %s", host)).
			WithHost(host).WithDomain(host).WithSource(s.Name()).WithTags("subdomain", "rapiddns")
		assets = append(assets, a)
		if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
			break
		}
	}
	return assets, nil
}
