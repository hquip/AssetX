package maltiverse

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type Maltiverse struct {
	*source.BaseSource
	client *req.Client
}

func NewMaltiverse() *Maltiverse {
	s := &Maltiverse{BaseSource: source.NewBaseSource("maltiverse")}
	s.buildClient()
	return s
}

func (s *Maltiverse) Name() string      { return s.BaseSource.Name() }
func (s *Maltiverse) Accepts() []string { return []string{"ip", "domain", "hash"} }
func (s *Maltiverse) NeedsKey() bool    { return false }
func (s *Maltiverse) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *Maltiverse) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if s.Key() != "" {
		s.client.SetCommonHeader("Authorization", "Bearer "+s.Key())
	}
}

func (s *Maltiverse) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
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
	path := "hostname/"
	if net.ParseIP(target) != nil {
		path = "ip/"
	} else if isMaltiverseHash(target) {
		path = "sample/"
	}
	resp, err := s.client.R().SetContext(ctx).Get("https://api.maltiverse.com/" + path + strings.TrimSpace(target))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("maltiverse status %d", resp.StatusCode)
	}
	data := gjson.Parse(resp.String())
	asset := models.NewAsset().WithTitle("[Maltiverse] "+target).WithSource(s.Name()).WithTags("maltiverse", data.Get("classification").String()).WithRaw("classification", data.Get("classification").String()).WithRaw("type", data.Get("type").String())
	if net.ParseIP(target) != nil {
		asset.WithIP(target)
	} else if strings.Contains(target, ".") {
		asset.WithHost(target).WithDomain(target)
	} else {
		asset.WithRaw("hash", target)
	}
	for _, tag := range data.Get("tag").Array() {
		asset.WithRaw("tag_"+tag.String(), tag.String())
	}
	return []*models.Asset{asset}, nil
}

func isMaltiverseHash(target string) bool {
	re := regexp.MustCompile(`(?i)^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$`)
	return re.MatchString(strings.TrimSpace(target))
}
