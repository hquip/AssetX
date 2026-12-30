package github_code

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type GitHubCode struct {
	*source.BaseSource
	client *req.Client
}

func NewGitHubCode() *GitHubCode {
	s := &GitHubCode{BaseSource: source.NewBaseSource("github_code")}
	s.buildClient()
	return s
}

func (s *GitHubCode) Name() string      { return s.BaseSource.Name() }
func (s *GitHubCode) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *GitHubCode) NeedsKey() bool    { return true }
func (s *GitHubCode) SetKey(key string) { s.BaseSource.SetKey(key); s.buildClient() }
func (s *GitHubCode) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *GitHubCode) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if s.Key() != "" {
		s.client.SetCommonHeader("Authorization", "token "+s.Key())
	}
}

func (s *GitHubCode) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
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
	queries := []string{target, fmt.Sprintf("%s in:file", target), fmt.Sprintf("%s filename:.env", target), fmt.Sprintf("%s extension:yaml", target)}
	seen := map[string]struct{}{}
	var assets []*models.Asset
	for _, query := range queries {
		if ctx.Err() != nil {
			return assets, ctx.Err()
		}
		endpoint := "https://api.github.com/search/code?q=" + url.QueryEscape(query) + "&per_page=50"
		resp, err := s.client.R().SetContext(ctx).Get(endpoint)
		if err != nil {
			return assets, err
		}
		if resp.StatusCode == 403 || resp.StatusCode == 422 {
			break
		}
		if resp.StatusCode != 200 {
			continue
		}
		for _, item := range gjson.Parse(resp.String()).Get("items").Array() {
			htmlURL := item.Get("html_url").String()
			if htmlURL == "" {
				continue
			}
			if _, ok := seen[htmlURL]; ok {
				continue
			}
			seen[htmlURL] = struct{}{}
			repo := item.Get("repository.full_name").String()
			path := item.Get("path").String()
			assets = append(assets, models.NewAsset().WithTitle(fmt.Sprintf("[GitHub] %s/%s", repo, path)).WithURL(htmlURL).WithSource(s.Name()).WithTags("code", "github").WithRaw("repo", repo).WithRaw("path", path).WithRaw("query", query))
			if len(assets) >= cfg.MaxAssets {
				return assets, nil
			}
		}
		time.Sleep(1500 * time.Millisecond)
	}
	return assets, nil
}
