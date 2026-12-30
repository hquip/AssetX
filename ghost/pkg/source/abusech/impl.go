package abusech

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

type AbuseCH struct {
	*source.BaseSource
	client *req.Client
}

func NewAbuseCH() *AbuseCH {
	s := &AbuseCH{BaseSource: source.NewBaseSource("abusech")}
	s.buildClient()
	return s
}

func (s *AbuseCH) Name() string      { return s.BaseSource.Name() }
func (s *AbuseCH) Accepts() []string { return []string{"ip", "domain", "url"} }
func (s *AbuseCH) NeedsKey() bool    { return false }
func (s *AbuseCH) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *AbuseCH) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
}

func (s *AbuseCH) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 50}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 50
	}
	if s.client == nil {
		s.buildClient()
	}
	var assets []*models.Asset
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		items, err := s.queryURL(ctx, target)
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	} else if net.ParseIP(target) != nil {
		items, err := s.queryHost(ctx, target)
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	} else {
		items, err := s.queryHost(ctx, target)
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	}
	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return assets, nil
}

func (s *AbuseCH) queryHost(ctx context.Context, host string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).SetFormData(map[string]string{"host": host}).Post("https://urlhaus-api.abuse.ch/v1/host/")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("abusech status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String())
	if data.Get("query_status").String() == "no_results" {
		return nil, nil
	}
	var assets []*models.Asset
	for _, item := range data.Get("urls").Array() {
		u := item.Get("url").String()
		threat := item.Get("threat").String()
		assets = append(assets, models.NewAsset().WithTitle("[URLhaus] "+u).WithURL(u).WithSource(s.Name()).WithTags("abusech", "urlhaus", "malware").WithRaw("threat", threat).WithRaw("url_status", item.Get("url_status").String()).WithRaw("host", host))
	}
	return assets, nil
}

func (s *AbuseCH) queryURL(ctx context.Context, rawURL string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).SetFormData(map[string]string{"url": rawURL}).Post("https://urlhaus-api.abuse.ch/v1/url/")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("abusech status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String())
	if data.Get("query_status").String() == "no_results" {
		return nil, nil
	}
	asset := models.NewAsset().WithTitle("[URLhaus] "+rawURL).WithURL(rawURL).WithSource(s.Name()).WithTags("abusech", "urlhaus", "malware").WithRaw("threat", data.Get("threat").String()).WithRaw("url_status", data.Get("url_status").String())
	return []*models.Asset{asset}, nil
}
