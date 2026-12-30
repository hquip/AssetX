package ransomware_live

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// RansomwareLive 查询 ransomware.live API
type RansomwareLive struct {
	*source.BaseSource
	client *req.Client
}

func NewRansomwareLive() *RansomwareLive {
	s := &RansomwareLive{BaseSource: source.NewBaseSource("ransomware_live")}
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Ghost/1.0")
	return s
}

func (s *RansomwareLive) Name() string                       { return s.BaseSource.Name() }
func (s *RansomwareLive) Accepts() []string                  { return []string{"domain", "company"} }
func (s *RansomwareLive) NeedsKey() bool                     { return false }
func (s *RansomwareLive) SetConfig(cfg map[string]any) error { return s.BaseSource.SetConfig(cfg) }

func (s *RansomwareLive) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 100}
	for _, opt := range opts {
		opt(cfg)
	}
	u := "https://api.ransomware.live/recentvictims"
	resp, err := s.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, fmt.Errorf("ransomware.live: %w", err)
	}
	if !gjson.Valid(resp.String()) {
		return nil, fmt.Errorf("invalid json")
	}
	var assets []*models.Asset
	lower := strings.ToLower(target)
	for _, item := range gjson.Parse(resp.String()).Array() {
		victim := item.Get("victim").String()
		group := item.Get("group_name").String()
		domain := item.Get("domain").String()
		discovered := item.Get("discovered").String()
		if !strings.Contains(strings.ToLower(victim+" "+domain), lower) {
			continue
		}
		a := models.NewAsset().WithTitle(fmt.Sprintf("[Ransomware] %s by %s", victim, group)).
			WithDomain(domain).WithHost(domain).WithSource(s.Name()).
			WithTags("ransomware", "darknet", group).
			WithRaw("victim", victim).WithRaw("group", group).
			WithRaw("discovered", discovered)
		assets = append(assets, a)
		if len(assets) >= cfg.MaxAssets {
			break
		}
	}
	return assets, nil
}
