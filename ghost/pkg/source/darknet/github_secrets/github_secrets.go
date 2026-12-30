package github_secrets

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

// GitHubSecrets 实现 GitHub 敏感信息搜索
type GitHubSecrets struct {
	*source.BaseSource
	client *req.Client
}

// NewGitHubSecrets 创建 GitHubSecrets
func NewGitHubSecrets() *GitHubSecrets {
	g := &GitHubSecrets{
		BaseSource: source.NewBaseSource("github_secrets"),
	}
	g.buildClient()
	return g
}

// Name 返回名称
func (g *GitHubSecrets) Name() string {
	return g.BaseSource.Name()
}

// Accepts 接受的输入类型
func (g *GitHubSecrets) Accepts() []string {
	return []string{"domain", "company", "keyword"}
}

// NeedsKey 是否需要 API Key
func (g *GitHubSecrets) NeedsKey() bool {
	return true
}

// SetKey 设置 API Key
func (g *GitHubSecrets) SetKey(key string) {
	g.BaseSource.SetKey(key)
	g.buildClient()
}

// SetConfig 设置配置
func (g *GitHubSecrets) SetConfig(cfg map[string]any) error {
	_ = g.BaseSource.SetConfig(cfg)
	g.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (g *GitHubSecrets) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if g.BaseSource.Key() != "" {
		c.SetCommonHeader("Authorization", "token "+g.BaseSource.Key())
	}
	g.client = c
}

// Search 执行搜索
func (g *GitHubSecrets) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	if g.client == nil {
		g.buildClient()
	}
	cfg := &source.SearchConfig{
		MaxAssets: 50,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	// 构造敏感信息搜索语句
	queries := []string{
		fmt.Sprintf("%s password", target),
		fmt.Sprintf("%s api_key", target),
		fmt.Sprintf("%s secret", target),
		fmt.Sprintf("%s token", target),
		fmt.Sprintf("%s private_key", target),
		fmt.Sprintf("%s credentials", target),
		fmt.Sprintf("%s .env", target),
		fmt.Sprintf("%s config", target),
		fmt.Sprintf("%s database", target),
		fmt.Sprintf("%s aws_access_key", target),
	}
	var allAssets []*models.Asset
	for _, query := range queries {
		u := fmt.Sprintf("https://api.github.com/search/code?q=%s&per_page=10", url.QueryEscape(query))
		resp, err := g.client.R().SetContext(ctx).Get(u)
		if err != nil {
			continue
		}
		if resp.StatusCode != 200 {
			continue
		}
		body := resp.String()
		if !gjson.Valid(body) {
			continue
		}
		data := gjson.Parse(body)
		for _, item := range data.Get("items").Array() {
			htmlURL := item.Get("html_url").String()
			repo := item.Get("repository.full_name").String()
			path := item.Get("path").String()
			sha := item.Get("sha").String()
			asset := models.NewAsset().
				WithTitle(fmt.Sprintf("[GitHub Secrets] %s/%s", repo, path)).
				WithURL(htmlURL).
				WithSource(g.Name()).
				WithTags("github", "secret", "darknet").
				WithRaw("repo", repo).
				WithRaw("path", path).
				WithRaw("sha", sha).
				WithRaw("query", query)
			allAssets = append(allAssets, asset)
		}
		time.Sleep(2 * time.Second) // 避免限速
	}
	if len(allAssets) > cfg.MaxAssets {
		allAssets = allAssets[:cfg.MaxAssets]
	}
	return allAssets, nil
}
