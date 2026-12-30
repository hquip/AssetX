package chaos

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

type Chaos struct {
	*source.BaseSource
	client *req.Client
}

func NewChaos() *Chaos {
	s := &Chaos{BaseSource: source.NewBaseSource("chaos")}
	s.buildClient()
	return s
}

func (s *Chaos) Name() string      { return s.BaseSource.Name() }
func (s *Chaos) Accepts() []string { return []string{"domain"} }
func (s *Chaos) NeedsKey() bool    { return true }
func (s *Chaos) SetKey(key string) { s.BaseSource.SetKey(key); s.buildClient() }
func (s *Chaos) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *Chaos) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if s.Key() != "" {
		s.client.SetCommonHeader("Authorization", s.Key())
	}
}

func (s *Chaos) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if s.Key() == "" {
		return nil, fmt.Errorf("chaos needs api key")
	}
	if s.client == nil {
		s.buildClient()
	}
	resp, err := s.client.R().SetContext(ctx).Get("https://dns.projectdiscovery.io/dns/" + strings.TrimSpace(target) + "/subdomains")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("chaos status %d", resp.StatusCode)
	}
	var assets []*models.Asset
	for _, item := range gjson.Parse(resp.String()).Get("subdomains").Array() {
		sub := strings.TrimSpace(item.String())
		if sub == "" {
			continue
		}
		host := sub
		if !strings.HasSuffix(host, "."+target) && host != target {
			host = host + "." + target
		}
		assets = append(assets, models.NewAsset().WithTitle("[Chaos] "+host).WithHost(host).WithDomain(target).WithSource(s.Name()).WithTags("subdomain", "chaos"))
		if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
			break
		}
	}
	return assets, nil
}
