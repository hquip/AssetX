package telegram_leaks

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

// TelegramLeaks 通过 Telegram Bot API 搜索关注频道。
// 需要 enabled=true + bot_token + channels；默认禁用，不会发请求。
type TelegramLeaks struct {
	*source.BaseSource
	client   *req.Client
	enabled  bool
	botToken string
	channels []string
}

// NewTelegramLeaks 创建 TelegramLeaks
func NewTelegramLeaks() *TelegramLeaks {
	t := &TelegramLeaks{
		BaseSource: source.NewBaseSource("telegram_leaks"),
	}
	t.buildClient()
	return t
}

// Name 返回名称
func (t *TelegramLeaks) Name() string {
	return t.BaseSource.Name()
}

// Accepts 接受的输入类型
func (t *TelegramLeaks) Accepts() []string {
	return []string{"keyword", "domain"}
}

// NeedsKey 是否需要 API Key
func (t *TelegramLeaks) NeedsKey() bool {
	return false
}

// SetConfig 设置配置：enabled / bot_token / channels
func (t *TelegramLeaks) SetConfig(cfg map[string]any) error {
	_ = t.BaseSource.SetConfig(cfg)
	if v, ok := cfg["enabled"].(bool); ok {
		t.enabled = v
	}
	if v, ok := cfg["bot_token"].(string); ok {
		t.botToken = v
	}
	if v, ok := cfg["channels"].([]string); ok {
		t.channels = v
	} else if v, ok := cfg["channels"].([]any); ok {
		t.channels = nil
		for _, x := range v {
			if s, ok2 := x.(string); ok2 {
				t.channels = append(t.channels, s)
			}
		}
	}
	t.buildClient()
	return nil
}

// buildClient 构建 HTTP 客户端
func (t *TelegramLeaks) buildClient() {
	c := source.NewClient()
	c.SetTimeout(30 * time.Second)
	c.SetUserAgent("Mozilla/5.0 (compatible; Ghost/1.0)")
	t.client = c
}

// Search 执行搜索
func (t *TelegramLeaks) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{
		MaxAssets: 50,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	// 默认禁用：缺 enabled / bot_token / channels 时静默返回空。
	// 启用后通过 Bot API getUpdates 拉取 bot 已加入频道的最近消息并按 target 过滤。
	if !t.enabled || t.botToken == "" {
		return nil, nil
	}
	u := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?limit=%d", url.PathEscape(t.botToken), cfg.MaxAssets)
	resp, err := t.client.R().SetContext(ctx).Get(u)
	if err != nil {
		return nil, fmt.Errorf("request telegram: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("telegram api status %d", resp.StatusCode)
	}
	body := resp.String()
	if !gjson.Valid(body) {
		return nil, fmt.Errorf("invalid json")
	}
	data := gjson.Parse(body)
	targetLow := strings.ToLower(target)
	var allAssets []*models.Asset
	for _, item := range data.Get("result").Array() {
		msg := item.Get("channel_post")
		if !msg.Exists() {
			msg = item.Get("message")
		}
		text := msg.Get("text").String()
		if text == "" || !strings.Contains(strings.ToLower(text), targetLow) {
			continue
		}
		date := msg.Get("date").String()
		chat := msg.Get("chat.title").String()
		chatID := msg.Get("chat.id").Int()
		msgID := msg.Get("message_id").Int()
		title := text
		if len(title) > 200 {
			title = title[:200]
		}
		asset := models.NewAsset().
			WithTitle(fmt.Sprintf("[telegram/@%s] %s", chat, title)).
			WithURL(fmt.Sprintf("https://t.me/c/%d/%d", chatID, msgID)).
			WithSource(t.Name()).
			WithTags("telegram", "leak", "darknet", "high-value", fmt.Sprintf("channel:%s", chat)).
			WithRaw("text", text).
			WithRaw("date", date).
			WithRaw("chat", chat)
		allAssets = append(allAssets, asset)
	}
	if len(allAssets) > cfg.MaxAssets {
		allAssets = allAssets[:cfg.MaxAssets]
	}
	return allAssets, nil
}
