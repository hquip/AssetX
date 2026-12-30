package employee_dork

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

type EmployeeDork struct {
	*source.BaseSource
	client *req.Client
}

type dorkResult struct {
	title    string
	url      string
	snippet  string
	platform string
}

func NewEmployeeDork() *EmployeeDork {
	s := &EmployeeDork{BaseSource: source.NewBaseSource("employee_dork")}
	s.buildClient()
	return s
}

func (s *EmployeeDork) Name() string      { return s.BaseSource.Name() }
func (s *EmployeeDork) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *EmployeeDork) NeedsKey() bool    { return false }
func (s *EmployeeDork) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}
func (s *EmployeeDork) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
}

func (s *EmployeeDork) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 80}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 80
	}
	if s.client == nil {
		s.buildClient()
	}
	dorks := []string{fmt.Sprintf("site:linkedin.com/in %q", target), fmt.Sprintf("site:github.com %q", target), fmt.Sprintf("site:zhihu.com/people %q", target), fmt.Sprintf("site:weibo.com %q", target), fmt.Sprintf("site:maimai.cn %q", target)}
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
				assets = append(assets, models.NewAsset().WithTitle("[employee] "+res.title).WithURL(res.url).WithSource(s.Name()).WithTags("employee", "public", res.platform).WithRaw("platform", res.platform).WithRaw("snippet", res.snippet))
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

func (s *EmployeeDork) duckduckgo(ctx context.Context, query string, limit int) ([]dorkResult, error) {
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
		out = append(out, dorkResult{title: title, url: link, snippet: title, platform: employeePlatform(link)})
	}
	return out, nil
}

func employeePlatform(raw string) string {
	u := strings.ToLower(raw)
	switch {
	case strings.Contains(u, "linkedin.com"):
		return "linkedin"
	case strings.Contains(u, "github.com"):
		return "github"
	case strings.Contains(u, "zhihu.com"):
		return "zhihu"
	case strings.Contains(u, "weibo.com"):
		return "weibo"
	case strings.Contains(u, "maimai.cn"):
		return "maimai"
	}
	return "unknown"
}
