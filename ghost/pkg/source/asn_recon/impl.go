package asn_recon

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

type ASNRecon struct {
	*source.BaseSource
	client *req.Client
}

func NewASNRecon() *ASNRecon {
	s := &ASNRecon{BaseSource: source.NewBaseSource("asn_recon")}
	s.buildClient()
	return s
}

func (s *ASNRecon) Name() string      { return s.BaseSource.Name() }
func (s *ASNRecon) Accepts() []string { return []string{"domain", "company", "ip", "asn"} }
func (s *ASNRecon) NeedsKey() bool    { return false }
func (s *ASNRecon) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *ASNRecon) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
}

func (s *ASNRecon) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 200}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 200
	}
	if s.client == nil {
		s.buildClient()
	}
	var assets []*models.Asset
	if asn := asnFromString(target); asn != "" {
		items, err := s.prefixesByASN(ctx, asn)
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	} else if ip := net.ParseIP(target); ip != nil {
		items, err := s.asnByIP(ctx, ip.String())
		if err != nil {
			return nil, err
		}
		assets = append(assets, items...)
	} else {
		ips, _ := netx.Resolver(ctx).LookupIPAddr(ctx, target)
		for _, ip := range ips {
			items, err := s.asnByIP(ctx, ip.IP.String())
			if err == nil {
				assets = append(assets, items...)
			}
			if len(assets) >= cfg.MaxAssets {
				break
			}
		}
		if len(assets) == 0 {
			items, err := s.searchOrg(ctx, target)
			if err == nil {
				assets = append(assets, items...)
			}
		}
	}
	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return assets, nil
}

func (s *ASNRecon) prefixesByASN(ctx context.Context, asn string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).Get("https://api.bgpview.io/asn/" + strings.TrimPrefix(asn, "AS") + "/prefixes")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("bgpview status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String()).Get("data")
	var assets []*models.Asset
	for _, key := range []string{"ipv4_prefixes", "ipv6_prefixes"} {
		for _, item := range data.Get(key).Array() {
			prefix := item.Get("prefix").String()
			if prefix == "" {
				continue
			}
			assets = append(assets, models.NewAsset().WithTitle("[ASN] "+asn+" "+prefix).WithSource(s.Name()).WithTags("asn", "prefix").WithRaw("asn", asn).WithRaw("prefix", prefix))
		}
	}
	return assets, nil
}

func (s *ASNRecon) asnByIP(ctx context.Context, ip string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).Get("https://api.bgpview.io/ip/" + ip)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("bgpview status %d", resp.StatusCode)
	}
	var assets []*models.Asset
	for _, item := range gjson.Parse(resp.String()).Get("data.prefixes").Array() {
		asn := "AS" + item.Get("asn.asn").String()
		prefix := item.Get("prefix").String()
		name := item.Get("asn.name").String()
		assets = append(assets, models.NewAsset().WithTitle("[ASN] "+asn+" "+name).WithIP(ip).WithSource(s.Name()).WithTags("asn", "prefix").WithRaw("asn", asn).WithRaw("asn_name", name).WithRaw("prefix", prefix))
	}
	return assets, nil
}

func (s *ASNRecon) searchOrg(ctx context.Context, keyword string) ([]*models.Asset, error) {
	resp, err := s.client.R().SetContext(ctx).Get("https://api.bgpview.io/search?query=" + keyword)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, nil
	}
	var assets []*models.Asset
	for _, item := range gjson.Parse(resp.String()).Get("data.asns").Array() {
		asn := "AS" + item.Get("asn").String()
		name := item.Get("name").String()
		assets = append(assets, models.NewAsset().WithTitle("[ASN] "+asn+" "+name).WithSource(s.Name()).WithTags("asn", "org").WithRaw("asn", asn).WithRaw("asn_name", name))
	}
	return assets, nil
}

func asnFromString(target string) string {
	re := regexp.MustCompile(`(?i)^(?:AS)?(\d{1,10})$`)
	m := re.FindStringSubmatch(strings.TrimSpace(target))
	if len(m) != 2 {
		return ""
	}
	return "AS" + m[1]
}
