package fullhunt

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

type FullHunt struct {
	*source.BaseSource
	client *req.Client
}

func NewFullHunt() *FullHunt {
	s := &FullHunt{BaseSource: source.NewBaseSource("fullhunt")}
	s.buildClient()
	return s
}

func (s *FullHunt) Name() string      { return s.BaseSource.Name() }
func (s *FullHunt) Accepts() []string { return []string{"domain", "ip", "keyword"} }
func (s *FullHunt) NeedsKey() bool    { return true }
func (s *FullHunt) SetKey(key string) { s.BaseSource.SetKey(key); s.buildClient() }
func (s *FullHunt) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *FullHunt) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if s.Key() != "" {
		s.client.SetCommonHeader("X-API-KEY", s.Key())
	}
}

func (s *FullHunt) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if s.Key() == "" {
		return nil, fmt.Errorf("fullhunt needs api key")
	}
	if s.client == nil {
		s.buildClient()
	}
	var endpoint string
	if net.ParseIP(target) != nil {
		endpoint = "https://fullhunt.io/api/v1/host/" + url.PathEscape(target)
	} else {
		endpoint = "https://fullhunt.io/api/v1/domain/" + url.PathEscape(target) + "/subdomains"
	}
	resp, err := s.client.R().SetContext(ctx).Get(endpoint)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("fullhunt status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String())
	var assets []*models.Asset
	for _, item := range data.Get("hosts").Array() {
		host := item.String()
		if host == "" {
			continue
		}
		assets = append(assets, models.NewAsset().WithTitle("[FullHunt] "+host).WithHost(host).WithDomain(target).WithSource(s.Name()).WithTags("fullhunt", "subdomain"))
	}
	for _, item := range data.Get("data").Array() {
		ip := item.Get("ip").String()
		host := item.Get("host").String()
		port := int(item.Get("port").Int())
		service := item.Get("service").String()
		title := item.Get("title").String()
		asset := models.NewAsset().WithTitle(fmt.Sprintf("[FullHunt] %s:%d", ip, port)).WithHost(host).WithIP(ip).WithPort(port).WithService(service).WithSource(s.Name()).WithTags("fullhunt", "asset").WithRaw("port", strconv.Itoa(port)).WithRaw("title", title)
		assets = append(assets, asset)
	}
	if cfg.MaxAssets > 0 && len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return assets, nil
}
