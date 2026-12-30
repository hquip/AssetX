package tor_intel

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

// TorIntel 实现 Tor 情报查询
type TorIntel struct {
	*source.BaseSource
	client *req.Client
}

// NewTorIntel 创建 TorIntel
func NewTorIntel() *TorIntel {
	t := &TorIntel{
		BaseSource: source.NewBaseSource("tor_intel"),
	}
	t.buildClient()
	return t
}

// Name 返回名称
func (t *TorIntel) Name() string {
	return t.BaseSource.Name()
}

// Accepts 接受的输入类型
func (t *TorIntel) Accepts() []string {
	return []string{"domain", "keyword"}
}

// NeedsKey 是否需要 API Key
func (t *TorIntel) NeedsKey() bool {
	return false
}

// SetConfig 设置配置
func (t *TorIntel) SetConfig(cfg map[string]any) error {
	_ = t.BaseSource.SetConfig(cfg)
	t.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (t *TorIntel) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	t.client = c
}

// Search 执行搜索
func (t *TorIntel) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{
		MaxAssets: 50,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	u := fmt.Sprintf("https://check.torproject.org/torbulkexitlist?ip=%s", target)
	resp, err := t.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, fmt.Errorf("request tor project: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("tor project status %d", resp.StatusCode)
	}
	// 检查是否为 Tor 出口节点：torbulkexitlist 每行一个 IP，须整行精确匹配，
	// 避免 1.2.3.4 误命中 11.2.3.44 之类子串。
	isExit := false
	for _, line := range strings.Split(resp.String(), "\n") {
		if strings.TrimSpace(line) == target {
			isExit = true
			break
		}
	}
	if isExit {
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[Tor] %s (exit node)", target)).
			WithIP(target).
			WithSource(t.Name()).
			WithTags("tor", "exit_node", "darknet").
			WithRaw("type", "exit_node")
		return []*models.Asset{asset}, nil
	}

	// 模拟 Onion 服务查询
	if strings.HasSuffix(target, ".onion") {
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[Tor Onion] %s", target)).
			WithHost(target).
			WithSource(t.Name()).
			WithTags("tor", "onion", "darknet").
			WithRaw("type", "onion_service")
		return []*models.Asset{asset}, nil
	}

	return nil, nil
}
