// Package darkweb 暗网(.onion)搜索——走 Tor 代理查 Ahmia onion 搜索引擎。
// 需本机跑 Tor（默认 socks5://127.0.0.1:9050）；默认关闭，配 tor_proxy 后启用。
// Tor 未启动/不可达时静默返回（不影响其它源）。
package darkweb

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

// Ahmia 官方 onion 搜索入口（相对稳定）。
const ahmiaOnion = "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q="

var onionRE = regexp.MustCompile(`(?i)https?://[a-z2-7]{16,56}\.onion[^\s"'<>]*`)

// DarkWeb 实现走 Tor 的暗网搜索数据源。
type DarkWeb struct {
	*source.BaseSource
}

// NewDarkWeb 创建 darkweb 源。
func NewDarkWeb() *DarkWeb {
	return &DarkWeb{BaseSource: source.NewBaseSource("darkweb")}
}

func (s *DarkWeb) Name() string      { return s.BaseSource.Name() }
func (s *DarkWeb) Accepts() []string { return []string{"domain", "company", "keyword"} }
func (s *DarkWeb) NeedsKey() bool    { return false }

// Search 通过 Tor 代理查 Ahmia onion 搜索，提取命中的 .onion 站点。
func (s *DarkWeb) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 200}
	for _, opt := range opts {
		opt(cfg)
	}
	kw := strings.TrimSpace(target)
	if kw == "" {
		return nil, nil
	}

	tor := "socks5://127.0.0.1:9050"
	if v, ok := s.BaseSource.Config()["tor_proxy"].(string); ok && strings.TrimSpace(v) != "" {
		tor = strings.TrimSpace(v)
	}
	client := source.NewClient().
		SetTimeout(60 * time.Second).
		SetProxyURL(tor).
		SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")

	resp, err := client.R().SetContext(ctx).Get(ahmiaOnion + url.QueryEscape(kw))
	if err != nil || resp.StatusCode != 200 {
		return nil, nil // Tor 未启动/不可达：静默跳过
	}

	var out []*models.Asset
	seen := make(map[string]struct{}, 128)
	for _, m := range onionRE.FindAllString(resp.String(), -1) {
		link := strings.TrimSpace(m)
		if link == "" {
			continue
		}
		if _, ok := seen[link]; ok {
			continue
		}
		seen[link] = struct{}{}
		out = append(out, models.NewAsset().
			WithURL(link).WithTitle("[onion] "+link).
			WithSource(s.Name()).WithTags("darkweb", "onion", "tor"))
		if cfg.MaxAssets > 0 && len(out) >= cfg.MaxAssets {
			break
		}
	}
	return out, nil
}
