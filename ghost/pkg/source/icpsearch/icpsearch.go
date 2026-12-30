// Package icpsearch resolves ICP registration numbers to candidate domains
// from indexed third-party search snippets. It is a passive fallback for
// dedicated ICP lookup sites that are unavailable or require a cookie.
package icpsearch

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/PuerkitoBio/goquery"
	"github.com/imroc/req/v3"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

const (
	defaultSearchURL = "https://www.so.com/s?q=%s"
	defaultUA        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

var domainTokenRE = regexp.MustCompile(`(?i)(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9][a-z0-9-]{0,62})*\.(?:com\.cn|net\.cn|org\.cn|gov\.cn|com|cn|net|org|io|ai|co|cc|me|top|xyz|site|tech|cloud)`)

var ignoredHosts = []string{
	"so.com", "360.cn", "360.com", "bing.com", "baidu.com", "sogou.com",
}

// ICPSearch is a no-key ICP bootstrap source.
type ICPSearch struct {
	*source.BaseSource
	client    *req.Client
	searchURL string
	disabled  bool
}

// NewICPSearch creates a passive search-snippet fallback.
func NewICPSearch() *ICPSearch {
	return newICPSearch(defaultSearchURL)
}

func newICPSearch(searchURL string) *ICPSearch {
	return &ICPSearch{
		BaseSource: source.NewBaseSource("icp_search"),
		client: source.NewClient().SetTimeout(30 * time.Second).
			SetUserAgent(defaultUA),
		searchURL: searchURL,
	}
}

func (s *ICPSearch) Accepts() []string { return []string{"icp"} }
func (s *ICPSearch) NeedsKey() bool    { return false }

// SetConfig supports enabled, proxy and timeout.
func (s *ICPSearch) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	if v, ok := cfg["enabled"].(bool); ok {
		s.disabled = !v
	}
	if v, ok := cfg["proxy"].(string); ok && strings.TrimSpace(v) != "" {
		s.client.SetProxyURL(strings.TrimSpace(v))
	}
	if v, ok := cfg["timeout"].(int); ok && v > 0 {
		s.client.SetTimeout(time.Duration(v) * time.Second)
	}
	return nil
}

// Search queries an indexed third-party result page and extracts domains only
// from result snippets that contain the exact ICP number. The result page's own
// host is excluded, so an app-download article mentioning an ICP number does
// not become a false target domain.
func (s *ICPSearch) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	target = strings.TrimSpace(target)
	if target == "" || s.disabled || !looksLikeICP(target) {
		return nil, nil
	}
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}

	u := fmt.Sprintf(s.searchURL, url.QueryEscape(target))
	resp, err := s.getWithRetry(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("icp_search request: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("icp_search http %d", resp.StatusCode)
	}
	return parseSearchResults(resp.String(), target, cfg.MaxAssets)
}

func (s *ICPSearch) getWithRetry(ctx context.Context, u string) (*req.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		resp, err := s.client.R().
			SetContext(ctx).
			SetHeader("Accept-Language", "zh-CN,zh;q=0.9").
			Get(u)
		if err == nil && resp.StatusCode < 500 && resp.StatusCode != 429 {
			return resp, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("http %d", resp.StatusCode)
		}
		if attempt == 2 || !sleepContext(ctx, time.Duration(attempt+1)*200*time.Millisecond) {
			break
		}
	}
	return nil, lastErr
}

func parseSearchResults(html, target string, maxAssets int) ([]*models.Asset, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		return nil, fmt.Errorf("icp_search parse html: %w", err)
	}

	want := compactICP(target)
	seen := make(map[string]struct{})
	var out []*models.Asset
	doc.Find("li.res-list").EachWithBreak(func(_ int, result *goquery.Selection) bool {
		snippet := result.Find(".res-list-summary, .res-desc").Text()
		if snippet == "" || !strings.Contains(compactICP(snippet), want) {
			return true
		}
		resultHost := resultDestinationHost(result)
		for _, token := range domainTokenRE.FindAllString(snippet, -1) {
			domain := normalizeDomainToken(token)
			if domain == "" || relatedHost(domain, resultHost) || ignoredHost(domain) {
				continue
			}
			if _, ok := seen[domain]; ok {
				continue
			}
			seen[domain] = struct{}{}
			out = append(out, models.NewAsset().
				WithDomain(domain).
				WithHost(domain).
				WithICP(target).
				WithSource("icp_search").
				WithTags("icp-search", "search-engine", "indexed-evidence"))
			if maxAssets > 0 && len(out) >= maxAssets {
				return false
			}
		}
		return true
	})
	return out, nil
}

func resultDestinationHost(result *goquery.Selection) string {
	a := result.Find("h3 a").First()
	raw, _ := a.Attr("data-mdurl")
	if raw == "" {
		raw, _ = a.Attr("href")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// Some indexed snippets concatenate adjacent display fields, for example
// "www.dewu.comdewu.com". Cut a duplicated registrable domain at the first
// recognized suffix before normal validation.
func normalizeDomainToken(token string) string {
	d := strings.Trim(strings.ToLower(token), ".-/ ")
	d = strings.TrimPrefix(d, "www.")
	for _, suffix := range []string{".com.cn", ".net.cn", ".org.cn", ".gov.cn", ".com", ".cn", ".net", ".org", ".io", ".ai", ".co", ".cc", ".me", ".top", ".xyz", ".site", ".tech", ".cloud"} {
		if i := strings.Index(d, suffix); i > 0 {
			end := i + len(suffix)
			if end < len(d) && d[end:] == d[:end] {
				d = d[:end]
				break
			}
		}
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return ""
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
	}
	return d
}

func relatedHost(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func ignoredHost(host string) bool {
	for _, ignored := range ignoredHosts {
		if relatedHost(host, ignored) {
			return true
		}
	}
	return false
}

func compactICP(s string) string {
	return strings.ToUpper(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '\u00a0' {
			return -1
		}
		return r
	}, s))
}

func looksLikeICP(s string) bool {
	c := compactICP(s)
	return strings.Contains(c, "ICP") && strings.Contains(c, "备")
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
