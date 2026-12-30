package netdisk_search

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type NetdiskSearch struct {
	*source.BaseSource
	client *req.Client
}

type dorkResult struct {
	title    string
	url      string
	snippet  string
	platform string
}

func NewNetdiskSearch() *NetdiskSearch {
	s := &NetdiskSearch{BaseSource: source.NewBaseSource("netdisk_search")}
	s.buildClient()
	return s
}

func (s *NetdiskSearch) Name() string      { return s.BaseSource.Name() }
func (s *NetdiskSearch) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *NetdiskSearch) NeedsKey() bool    { return false }
func (s *NetdiskSearch) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *NetdiskSearch) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
}

func (s *NetdiskSearch) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 60}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 60
	}
	if s.client == nil {
		s.buildClient()
	}
	dorks := []string{
		fmt.Sprintf("site:pan.baidu.com %q", target), fmt.Sprintf("site:aliyundrive.com %q", target), fmt.Sprintf("site:drive.uc.cn %q", target), fmt.Sprintf("site:cloud.189.cn %q", target), fmt.Sprintf("site:share.weiyun.com %q", target),
	}
	seen := map[string]struct{}{}
	var assets []*models.Asset
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, dork := range dorks {
		wg.Add(1)
		go func(query string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results, err := s.duckduckgo(ctx, query, 12)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, res := range results {
				if _, ok := seen[res.url]; ok {
					continue
				}
				seen[res.url] = struct{}{}
				assets = append(assets, models.NewAsset().WithTitle("[netdisk] "+res.title).WithURL(res.url).WithSource(s.Name()).WithTags("netdisk", "public", res.platform).WithRaw("platform", res.platform).WithRaw("snippet", res.snippet))
				if len(assets) >= cfg.MaxAssets {
					return
				}
			}
		}(dork)
	}
	wg.Wait()
	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return assets, nil
}

func (s *NetdiskSearch) duckduckgo(ctx context.Context, query string, limit int) ([]dorkResult, error) {
	endpoint := "https://api.duckduckgo.com/?q=" + url.QueryEscape(query) + "&format=json&no_html=1&skip_disambig=1"
	resp, err := s.client.R().SetContext(ctx).Get(endpoint)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("duckduckgo status %d", resp.StatusCode)
	}
	var out []dorkResult
	for i, item := range gjson.Parse(resp.String()).Get("RelatedTopics").Array() {
		if i >= limit {
			break
		}
		title := item.Get("Text").String()
		link := item.Get("FirstURL").String()
		if title == "" || link == "" {
			continue
		}
		out = append(out, dorkResult{title: title, url: link, snippet: title, platform: detectNetdisk(link)})
	}
	return out, nil
}

func detectNetdisk(raw string) string {
	u := strings.ToLower(raw)
	switch {
	case strings.Contains(u, "pan.baidu.com"):
		return "baidu"
	case strings.Contains(u, "aliyundrive.com"):
		return "aliyundrive"
	case strings.Contains(u, "cloud.189.cn"):
		return "189cloud"
	case strings.Contains(u, "weiyun.com"):
		return "weiyun"
	case strings.Contains(u, "drive.uc.cn"):
		return "uc"
	}
	return "unknown"
}
