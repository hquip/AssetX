package threatminer

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

type ThreatMiner struct {
	*source.BaseSource
	client *req.Client
}

func NewThreatMiner() *ThreatMiner {
	s := &ThreatMiner{BaseSource: source.NewBaseSource("threatminer")}
	s.client = source.NewClient().SetTimeout(30 * time.Second).SetUserAgent("Ghost/1.0")
	return s
}

func (s *ThreatMiner) Name() string                       { return s.BaseSource.Name() }
func (s *ThreatMiner) Accepts() []string                  { return []string{"domain", "ip"} }
func (s *ThreatMiner) NeedsKey() bool                     { return false }
func (s *ThreatMiner) SetConfig(cfg map[string]any) error { return s.BaseSource.SetConfig(cfg) }

func (s *ThreatMiner) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	u := fmt.Sprintf("https://api.threatminer.org/v2/domain.php?q=%s&rt=5", target)
	resp, err := s.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, fmt.Errorf("threatminer: %w", err)
	}
	parsed := gjson.Parse(resp.String())
	// status_code "200"=正常；其余（"404" 无数据 / "500" 错误 / 限流）直接返回空，
	// 避免把错误响应里的空 results 当成"无资产"静默吞掉。
	if sc := parsed.Get("status_code").String(); sc != "" && sc != "200" {
		return nil, nil
	}
	var assets []*models.Asset
	seen := make(map[string]struct{}, 256)
	for _, item := range parsed.Get("results").Array() {
		host := strings.ToLower(strings.TrimSpace(item.String()))
		host = strings.TrimPrefix(host, "*.") // 剥通配符前缀，保证跨源去重命中
		host = strings.TrimRight(host, ".")
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		a := models.NewAsset().WithTitle(fmt.Sprintf("[ThreatMiner] %s", host)).
			WithHost(host).WithDomain(host).WithSource(s.Name()).WithTags("threatminer", "pdns")
		assets = append(assets, a)
		if cfg.MaxAssets > 0 && len(assets) >= cfg.MaxAssets {
			break
		}
	}
	return assets, nil
}
