// Package gitlab_code 通过 GitLab 全局代码搜索 API 发现泄露在公开/自建 GitLab 上的
// 与目标相关的代码、配置、凭据线索。补齐 github_code / gitee_code 之外的 GitLab 维度。
//
// GitLab 全局 blobs 搜索（scope=blobs）需要个人访问令牌（PRIVATE-TOKEN）。
// 未配置 key 时该源自动跳过（NeedsKey=true，由上层调度决定是否启用）。
package gitlab_code

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

// GitLabCode GitLab 代码搜索数据源
type GitLabCode struct {
	*source.BaseSource
	client  *req.Client
	baseURL string // 允许指向自建 GitLab，默认 gitlab.com
}

// NewGitLabCode 创建 GitLabCode
func NewGitLabCode() *GitLabCode {
	s := &GitLabCode{BaseSource: source.NewBaseSource("gitlab_code"), baseURL: "https://gitlab.com"}
	s.buildClient()
	return s
}

func (s *GitLabCode) Name() string      { return s.BaseSource.Name() }
func (s *GitLabCode) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *GitLabCode) NeedsKey() bool    { return true }
func (s *GitLabCode) SetKey(key string) { s.BaseSource.SetKey(key); s.buildClient() }

func (s *GitLabCode) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	// 支持自建 GitLab 实例：config 里的 base_url / instance
	if v, ok := cfg["base_url"].(string); ok && v != "" {
		s.baseURL = strings.TrimRight(v, "/")
	} else if v, ok := cfg["instance"].(string); ok && v != "" {
		s.baseURL = strings.TrimRight(v, "/")
	}
	s.buildClient()
	return nil
}

func (s *GitLabCode) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	if s.Key() != "" {
		s.client.SetCommonHeader("PRIVATE-TOKEN", s.Key())
	}
}

func (s *GitLabCode) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 50}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 50
	}
	if s.Key() == "" {
		return nil, fmt.Errorf("gitlab_code needs key (PRIVATE-TOKEN)")
	}
	if s.client == nil {
		s.buildClient()
	}
	if s.baseURL == "" {
		s.baseURL = "https://gitlab.com"
	}

	// 多组查询扩大命中面：裸目标 + 常见敏感文件名
	queries := []string{
		target,
		fmt.Sprintf("%s filename:.env", target),
		fmt.Sprintf("%s filename:config", target),
	}
	seen := map[string]struct{}{}
	var assets []*models.Asset
	var lastErr error
	for _, query := range queries {
		if ctx.Err() != nil {
			return assets, ctx.Err()
		}
		endpoint := fmt.Sprintf("%s/api/v4/search?scope=blobs&search=%s&per_page=50",
			s.baseURL, url.QueryEscape(query))
		resp, err := s.client.R().SetContext(ctx).Get(endpoint)
		if err != nil {
			lastErr = err
			continue
		}
		// 401/403：token 无效或无搜索权限；429：限流 —— 均中断后续查询
		if resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429 {
			break
		}
		if resp.StatusCode != 200 {
			continue
		}
		for _, item := range gjson.Parse(resp.String()).Array() {
			projID := item.Get("project_id").String()
			path := item.Get("path").String()
			ref := item.Get("ref").String()
			if path == "" {
				continue
			}
			// GitLab blobs 搜索不直接给 web_url，用 project_id+ref+path 组装去重键
			key := projID + "|" + ref + "|" + path
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			a := models.NewAsset().
				WithTitle(fmt.Sprintf("[GitLab] project#%s %s", projID, path)).
				WithSource(s.Name()).
				WithTags("code", "gitlab").
				WithRaw("project_id", projID).
				WithRaw("path", path).
				WithRaw("ref", ref).
				WithRaw("query", query)
			if data := item.Get("data").String(); data != "" {
				a.WithRaw("snippet", truncate(data, 300))
			}
			assets = append(assets, a)
			if len(assets) >= cfg.MaxAssets {
				return assets, nil
			}
		}
		time.Sleep(1200 * time.Millisecond)
	}
	if len(assets) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return assets, nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
