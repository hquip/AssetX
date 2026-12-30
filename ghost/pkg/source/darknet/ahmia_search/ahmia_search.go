package ahmia_search

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

var (
	reAhmiaToken = regexp.MustCompile(`(?i)<input\s+type="hidden"\s+name="([a-f0-9]+)"\s+value="([a-f0-9]+)"`)
	reAhmiaBlock = regexp.MustCompile(`(?is)<li[^>]*class="result"[^>]*>(.*?)</li>`)
	reAhmiaHref  = regexp.MustCompile(`(?is)<h4[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>`)
	reAhmiaDesc  = regexp.MustCompile(`(?is)<p[^>]*>(.*?)</p>`)
	reAhmiaCite  = regexp.MustCompile(`(?is)<cite[^>]*>(.*?)</cite>`)
	reAhmiaSeen  = regexp.MustCompile(`(?i)data-timestamp="([^"]+)"`)
	reAhmiaOnion = regexp.MustCompile(`(?i)https?://([a-z2-7]{16}|[a-z2-7]{56})\.onion(?:/[^\s"<>']*)?`)
	reAhmiaTags  = regexp.MustCompile(`<[^>]+>`)
	reAhmiaWS    = regexp.MustCompile(`\s+`)
)

func ahmiaStrip(s string) string {
	if s == "" {
		return ""
	}
	s = reAhmiaTags.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	return strings.TrimSpace(reAhmiaWS.ReplaceAllString(s, " "))
}

func ahmiaExtractOnion(href string) string {
	if href == "" {
		return ""
	}
	if idx := strings.Index(href, "redirect_url="); idx >= 0 {
		rest := href[idx+len("redirect_url="):]
		if amp := strings.IndexByte(rest, '&'); amp >= 0 {
			rest = rest[:amp]
		}
		if dec, err := url.QueryUnescape(rest); err == nil {
			return dec
		}
	}
	if strings.Contains(href, ".onion") {
		return href
	}
	if m := reAhmiaOnion.FindString(href); m != "" {
		return m
	}
	return ""
}

// AhmiaSearch 实现 Ahmia 暗网搜索引擎
type AhmiaSearch struct {
	*source.BaseSource
	client *req.Client
}

// NewAhmiaSearch 创建 AhmiaSearch
func NewAhmiaSearch() *AhmiaSearch {
	a := &AhmiaSearch{
		BaseSource: source.NewBaseSource("ahmia_search"),
	}
	a.buildClient()
	return a
}

// Name 返回名称
func (a *AhmiaSearch) Name() string {
	return a.BaseSource.Name()
}

// Accepts 接受的输入类型
func (a *AhmiaSearch) Accepts() []string {
	return []string{"keyword"}
}

// NeedsKey 是否需要 API Key
func (a *AhmiaSearch) NeedsKey() bool {
	return false
}

// SetConfig 设置配置
func (a *AhmiaSearch) SetConfig(cfg map[string]any) error {
	_ = a.BaseSource.SetConfig(cfg)
	a.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (a *AhmiaSearch) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	a.client = c
}

// Search 执行搜索
func (a *AhmiaSearch) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 30}
	for _, opt := range opts {
		opt(cfg)
	}
	q := strings.TrimSpace(target)
	if q == "" {
		return nil, nil
	}

	// 2) 带 token 查询
	base := "https://ahmia.fi/search/"
	tokName, tokVal := "", ""
	if r1, err := a.client.R().SetContext(ctx).Get(base); err == nil && r1.StatusCode == 200 {
		if m := reAhmiaToken.FindStringSubmatch(r1.String()); len(m) == 3 {
			tokName, tokVal = m[1], m[2]
		}
	}

	// 2) 带 token 查询
	params := url.Values{}
	params.Set("q", q)
	if tokName != "" && tokVal != "" {
		params.Set(tokName, tokVal)
	}
	resp, err := a.client.R().SetContext(ctx).Get(base + "?" + params.Encode())
	if err != nil {
		return nil, fmt.Errorf("request ahmia: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ahmia search status %d", resp.StatusCode)
	}
	body := resp.String()

	var out []*models.Asset
	seen := make(map[string]struct{})
	qlow := strings.ToLower(q)

	blocks := reAhmiaBlock.FindAllStringSubmatch(body, -1)
	if len(blocks) == 0 {
		// fallback：直接抓所有 .onion url
		for _, m := range reAhmiaOnion.FindAllString(body, -1) {
			host := strings.SplitN(strings.SplitN(m, "://", 2)[1], "/", 2)[0]
			host = strings.ToLower(host)
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			out = append(out, models.NewAsset().
				WithURL(m).WithHost(host).WithDomain(host).
				WithTitle(fmt.Sprintf("[ahmia/raw] %s", host)).
				WithSource(a.Name()).
				WithTags("darknet", "onion", "ahmia", "leak-hint").
				WithRaw("query", q))
			if len(out) >= cfg.MaxAssets {
				break
			}
		}
		return out, nil
	}

	for _, blk := range blocks {
		htmlBlk := blk[1]
		mh := reAhmiaHref.FindStringSubmatch(htmlBlk)
		if len(mh) < 3 {
			continue
		}
		hrefRaw := mh[1]
		titleRaw := ahmiaStrip(mh[2])
		cite := ""
		if mc := reAhmiaCite.FindStringSubmatch(htmlBlk); len(mc) > 1 {
			cite = ahmiaStrip(mc[1])
		}
		desc := ""
		if md := reAhmiaDesc.FindStringSubmatch(htmlBlk); len(md) > 1 {
			desc = ahmiaStrip(md[1])
		}
		lastSeen := ""
		if ms := reAhmiaSeen.FindStringSubmatch(htmlBlk); len(ms) > 1 {
			lastSeen = ms[1]
		}
		onionURL := ahmiaExtractOnion(hrefRaw)
		if onionURL == "" && cite != "" {
			if strings.HasPrefix(cite, "http") {
				onionURL = cite
			} else {
				onionURL = "http://" + cite
			}
		}
		if onionURL == "" {
			continue
		}
		host := strings.ToLower(strings.SplitN(strings.SplitN(onionURL, "://", 2)[1], "/", 2)[0])
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}

		tags := []string{"darknet", "onion", "ahmia"}
		low := strings.ToLower(titleRaw + " " + desc + " " + host)
		for _, kw := range []string{"leak", "dump", "pwned", "breach", "stealer", "combo", "credential"} {
			if strings.Contains(low, kw) {
				tags = append(tags, "leak-hint")
				break
			}
		}
		for _, kw := range []string{"ransom", "victim", "lockbit", "alphv", "blackcat", "clop", "akira", "cl0p"} {
			if strings.Contains(low, kw) {
				tags = append(tags, "ransomware-hint")
				break
			}
		}
		if qlow != "" && strings.Contains(low, qlow) {
			tags = append(tags, "target-mention")
		}

		title := titleRaw
		if title == "" {
			title = host
		}
		if len(title) > 200 {
			title = title[:200]
		}
		a := models.NewAsset().
			WithURL(onionURL).WithHost(host).WithDomain(host).
			WithTitle("[ahmia] "+title).
			WithSource("ahmia_search").
			WithTags(tags...).
			WithRaw("query", q).WithRaw("desc", desc).WithRaw("cite", cite).WithRaw("last_seen", lastSeen)
		out = append(out, a)
		if len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}

var _ = time.Second // keep time import
