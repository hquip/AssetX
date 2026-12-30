// Package bing Bing 搜索引擎子域爬取（site: 语法，被动，不碰目标）。
// 反爬较强、结果有限，尽力而为；失败时静默返回。
package bing

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

const defaultBingEndpoint = "https://www.bing.com/search"

// Bing 实现 Bing 搜索引擎子域数据源。
type Bing struct {
	*source.BaseSource
	client       *req.Client
	endpoint     string
	maxPages     int
	requestDelay time.Duration
	retryDelay   time.Duration
}

// NewBing 创建 Bing 源。
func NewBing() *Bing {
	return &Bing{
		BaseSource: source.NewBaseSource("bing"),
		client: source.NewClient().SetTimeout(30 * time.Second).
			SetUserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
		endpoint:     defaultBingEndpoint,
		maxPages:     10,
		requestDelay: time.Second,
		retryDelay:   500 * time.Millisecond,
	}
}

func (s *Bing) Name() string      { return s.BaseSource.Name() }
func (s *Bing) Accepts() []string { return []string{"domain"} }
func (s *Bing) NeedsKey() bool    { return false }

func (s *Bing) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	if proxy, ok := cfg["proxy"].(string); ok && strings.TrimSpace(proxy) != "" {
		s.client.SetProxyURL(strings.TrimSpace(proxy))
	}
	if timeout, ok := cfg["timeout"].(int); ok && timeout > 0 {
		s.client.SetTimeout(time.Duration(timeout) * time.Second)
	}
	if userAgent, ok := cfg["user_agent"].(string); ok && strings.TrimSpace(userAgent) != "" {
		s.client.SetUserAgent(strings.TrimSpace(userAgent))
	}
	if pages, ok := cfg["max_pages"].(int); ok && pages > 0 {
		if pages > 20 {
			pages = 20
		}
		s.maxPages = pages
	}
	if delayMS, ok := cfg["delay_ms"].(int); ok && delayMS >= 0 {
		if delayMS > 5000 {
			delayMS = 5000
		}
		s.requestDelay = time.Duration(delayMS) * time.Millisecond
	}
	if retryMS, ok := cfg["retry_delay_ms"].(int); ok && retryMS >= 0 {
		if retryMS > 5000 {
			retryMS = 5000
		}
		s.retryDelay = time.Duration(retryMS) * time.Millisecond
	}
	return nil
}

var bingHostPattern = regexp.MustCompile(`(?i)(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`)

// Search 用 site: 语法翻页爬取目标域的子域。
func (s *Bing) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 1000}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "."))
	if domain == "" || !strings.Contains(domain, ".") {
		return nil, nil
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 256)
	q := "site:" + domain
	pages := s.maxPages
	if pages <= 0 {
		pages = 10
	}
	endpoint := strings.TrimSpace(s.endpoint)
	if endpoint == "" {
		endpoint = defaultBingEndpoint
	}
	emptyPages := 0
	for page := 0; page < pages; page++ {
		first := page*10 + 1
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid Bing endpoint: %w", err)
		}
		query := u.Query()
		query.Set("q", q)
		query.Set("count", "10")
		query.Set("first", fmt.Sprintf("%d", first))
		u.RawQuery = query.Encode()
		resp, err := s.fetchPage(ctx, u.String())
		if err != nil {
			return out, err
		}
		if resp.StatusCode != http.StatusOK {
			return out, fmt.Errorf("bing search status %d", resp.StatusCode)
		}
		body := resp.String()
		if bingChallengePage(body) {
			return out, fmt.Errorf("bing search returned an anti-bot challenge")
		}
		added := 0
		for _, m := range bingHostPattern.FindAllString(body, -1) {
			host := strings.ToLower(strings.TrimSpace(m))
			if host == "" || host == domain || !strings.HasSuffix(host, "."+domain) {
				continue
			}
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			added++
			out = append(out, models.NewAsset().
				WithDomain(host).WithHost(host).
				WithSource(s.Name()).WithTags("bing", "subdomain", "search-engine"))
			if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
				return out, nil
			}
		}
		if added == 0 {
			emptyPages++
			if emptyPages >= 2 {
				break
			}
		} else {
			emptyPages = 0
		}
		if page+1 >= pages {
			break
		}
		if serr := sleepCtx(ctx, s.requestDelay); serr != nil {
			break
		}
	}
	return out, nil
}

func (s *Bing) fetchPage(ctx context.Context, targetURL string) (*req.Response, error) {
	var lastResponse *req.Response
	var lastError error
	for attempt := 0; attempt < 2; attempt++ {
		response, err := s.client.R().SetContext(ctx).Get(targetURL)
		lastResponse, lastError = response, err
		if err == nil && response != nil && response.StatusCode != http.StatusTooManyRequests && response.StatusCode < 500 {
			return response, nil
		}
		if ctx.Err() != nil || attempt == 1 {
			break
		}
		delay := s.retryDelay
		if response != nil && response.StatusCode == http.StatusTooManyRequests {
			if seconds, parseErr := strconv.Atoi(strings.TrimSpace(response.Header.Get("Retry-After"))); parseErr == nil && seconds > 0 && seconds <= 5 {
				delay = time.Duration(seconds) * time.Second
			}
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return response, err
		}
	}
	if lastError != nil {
		return lastResponse, fmt.Errorf("bing search request: %w", lastError)
	}
	return lastResponse, nil
}

func bingChallengePage(body string) bool {
	body = strings.ToLower(body)
	for _, marker := range []string{"verify you are a human", "unusual traffic", "b_captcha", "challenge-form"} {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
