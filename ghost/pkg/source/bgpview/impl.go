package bgpview

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

type BGPView struct {
	*source.BaseSource
	client *req.Client
}

func NewBGPView() *BGPView {
	s := &BGPView{BaseSource: source.NewBaseSource("bgpview")}
	s.buildClient()
	return s
}

func (s *BGPView) Name() string      { return s.BaseSource.Name() }
func (s *BGPView) Accepts() []string { return []string{"ip", "asn", "domain"} }
func (s *BGPView) NeedsKey() bool    { return false }
func (s *BGPView) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *BGPView) buildClient() {
	timeout := 30 * time.Second
	if v, ok := s.Config()["timeout"].(int); ok && v > 0 {
		timeout = time.Duration(v) * time.Second
	}
	s.client = source.NewClient().SetTimeout(timeout).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
}

func (s *BGPView) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 100}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 100
	}
	if s.client == nil {
		s.buildClient()
	}
	var assets []*models.Asset
	if asn := extractASN(target); asn != "" {
		items, err := s.queryASN(ctx, asn)
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	} else if ip := net.ParseIP(target); ip != nil {
		items, err := s.queryIP(ctx, ip.String())
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	} else {
		ips, _ := netx.Resolver(ctx).LookupIPAddr(ctx, target)
		for _, ip := range ips {
			items, err := s.queryIP(ctx, ip.IP.String())
			if err == nil {
				assets = append(assets, items...)
			}
			if len(assets) >= cfg.MaxAssets {
				break
			}
		}
	}
	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return dedupeAssets(assets), nil
}

func (s *BGPView) queryASN(ctx context.Context, asn string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).Get("https://api.bgpview.io/asn/" + strings.TrimPrefix(strings.ToUpper(asn), "AS") + "/prefixes")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("bgpview status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String()).Get("data")
	var assets []*models.Asset
	for _, path := range []string{"ipv4_prefixes", "ipv6_prefixes"} {
		for _, item := range data.Get(path).Array() {
			prefix := item.Get("prefix").String()
			if prefix == "" {
				continue
			}
			asset := models.NewAsset().WithTitle("[BGPView] "+prefix).WithSource(s.Name()).WithTags("bgp", "prefix").WithRaw("asn", asn).WithRaw("prefix", prefix)
			assets = append(assets, asset)
		}
	}
	return assets, nil
}

func (s *BGPView) queryIP(ctx context.Context, ip string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).Get("https://api.bgpview.io/ip/" + ip)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("bgpview status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String()).Get("data")
	var assets []*models.Asset
	for _, item := range data.Get("prefixes").Array() {
		prefix := item.Get("prefix").String()
		asn := item.Get("asn.asn").String()
		name := item.Get("asn.name").String()
		if prefix == "" {
			continue
		}
		assets = append(assets, models.NewAsset().WithTitle("[BGPView] "+prefix).WithIP(ip).WithSource(s.Name()).WithTags("bgp", "prefix").WithRaw("asn", asn).WithRaw("asn_name", name).WithRaw("prefix", prefix))
	}
	return assets, nil
}

func extractASN(target string) string {
	re := regexp.MustCompile(`(?i)^(?:AS)?(\d{1,10})$`)
	m := re.FindStringSubmatch(strings.TrimSpace(target))
	if len(m) != 2 {
		return ""
	}
	return "AS" + m[1]
}

func dedupeAssets(in []*models.Asset) []*models.Asset {
	seen := map[string]struct{}{}
	out := make([]*models.Asset, 0, len(in))
	for _, a := range in {
		if a == nil {
			continue
		}
		k := a.Key()
		if k == "" {
			k = a.Title
		}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, a)
	}
	return out
}
