package source_map_leak

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/imroc/req/v3"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	wb "github.com/hquip/agent_ai/pkg/source/internal/wayback"
)

type SourceMapLeak struct {
	*source.BaseSource
	client *req.Client
}

func NewSourceMapLeak() *SourceMapLeak {
	s := &SourceMapLeak{BaseSource: source.NewBaseSource("source_map_leak")}
	s.buildClient()
	return s
}

func (s *SourceMapLeak) Name() string      { return s.BaseSource.Name() }
func (s *SourceMapLeak) Accepts() []string { return []string{"domain", "url"} }
func (s *SourceMapLeak) NeedsKey() bool    { return false }
func (s *SourceMapLeak) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}
func (s *SourceMapLeak) buildClient() {
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
}

func (s *SourceMapLeak) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 100}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 100
	}
	if s.client == nil {
		s.buildClient()
	}
	jsURLs := s.inputJSURLs(target, cfg)
	if len(jsURLs) == 0 {
		return nil, nil
	}
	directFetch := false
	if cfg.Extra != nil {
		if v, ok := cfg.Extra["direct_fetch"].(bool); ok {
			directFetch = v
		}
	}
	var assets []*models.Asset
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	for _, jsURL := range jsURLs {
		wg.Add(1)
		go func(js string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			mapURL := deriveMapURL(js)
			if mapURL == "" {
				return
			}
			fetchURL := mapURL
			via := "direct"
			if !directFetch {
				snap, err := wb.SnapshotURL(ctx, s.client, mapURL, true)
				if err != nil || snap == "" {
					return
				}
				fetchURL = snap
				via = "wayback"
			} else {
				resp, err := s.client.R().SetContext(ctx).Head(mapURL)
				if err != nil || resp.StatusCode != 200 {
					return
				}
			}
			resp, err := s.client.R().SetContext(ctx).Get(fetchURL)
			if err != nil || resp.StatusCode != 200 {
				return
			}
			sources := extractSources(resp.String())
			asset := models.NewAsset().WithTitle("[source_map] "+mapURL).WithURL(mapURL).WithSource(s.Name()).WithTags("frontend", "sourcemap", "via:"+via).WithRaw("js_url", js).WithRaw("snapshot", fetchURL).WithRaw("sources", strings.Join(sources, ","))
			mu.Lock()
			assets = append(assets, asset)
			mu.Unlock()
		}(jsURL)
	}
	wg.Wait()
	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return assets, nil
}

func (s *SourceMapLeak) inputJSURLs(target string, cfg *source.SearchConfig) []string {
	var out []string
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		out = append(out, target)
	}
	if cfg.Extra != nil {
		switch v := cfg.Extra["js_urls"].(type) {
		case []string:
			out = append(out, v...)
		case []any:
			for _, item := range v {
				if str, ok := item.(string); ok {
					out = append(out, str)
				}
			}
		}
	}
	return out
}

func deriveMapURL(jsURL string) string {
	u, err := url.Parse(jsURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	if strings.HasSuffix(u.Path, ".map") {
		return jsURL
	}
	if !strings.HasSuffix(u.Path, ".js") {
		return ""
	}
	u.Path += ".map"
	u.RawQuery = ""
	return u.String()
}

func extractSources(body string) []string {
	re := regexp.MustCompile(`"sources"\s*:\s*\[([^\]]+)\]`)
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		return nil
	}
	parts := strings.Split(m[1], ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.Trim(part, " \t\r\n\"")
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
