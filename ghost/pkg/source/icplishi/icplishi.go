// Package icplishi icplishi.com 备案号/公司名/域名反查全部备案域名。
//
// 相比 beianx，icplishi 免 cookie、免 key，一个 GET 直接返回全量子备案号表：
//
//	GET https://icplishi.com/{urlescape(备案号)}/
//	  → 页面含两张表：
//	    表1: 备案类型 / 备案主体
//	    表2: 子备案号 | 备案域名 | 更新时间（子备案号列用 rowspan 跨行，
//	         同一子备案号下的多个域名只有分组首行带子备案号单元格）
//
// 典型用途：输入主备案号（如 京ICP备10046444号）反查该主体名下所有根域名。
// 已注销的备案域名在页面用 <a class="delete"> 标记，本源保留但打 "已注销" tag。
package icplishi

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/imroc/req/v3"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

const (
	homepage     = "https://icplishi.com"
	searchURLTpl = homepage + "/%s/"
	defaultUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

// rateLimitMarks 命中任一即判定被限频/被拦，返回可读错误而非空结果，
// 让 runner/smoke 正确归类为 auth_required 而不是 ok。
var rateLimitMarks = []string{"请求过于频繁", "请稍后再试", "访问验证", "人机验证"}

// ICPLishi 数据源
type ICPLishi struct {
	*source.BaseSource
	client    *req.Client
	disabled  bool // 允许通过 config enabled:false 关闭；默认启用
	cookie    string
	searchURL string
}

// NewICPLishi 创建
func NewICPLishi() *ICPLishi {
	return newICPLishi(searchURLTpl)
}

func newICPLishi(searchURL string) *ICPLishi {
	return &ICPLishi{
		BaseSource: source.NewBaseSource("icplishi"),
		client: source.NewClient().SetTimeout(30 * time.Second).
			SetUserAgent(defaultUA).
			SetRedirectPolicy(req.NoRedirectPolicy()),
		searchURL: searchURL,
	}
}

// Accepts 接受的输入类型：备案号 / 公司名 / 域名。
func (s *ICPLishi) Accepts() []string { return []string{"icp", "company", "domain"} }

// NeedsKey 是否需要 API Key
func (s *ICPLishi) NeedsKey() bool { return false }

// SetConfig 配置（enabled / cookie / proxy / timeout）。默认启用（公开站点免 cookie）。
func (s *ICPLishi) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	// enabled 显式为 false 才关闭；缺省或 true 都保持启用。
	if v, ok := cfg["enabled"].(bool); ok && !v {
		s.disabled = true
	}
	if v, ok := cfg["cookie"].(string); ok {
		s.cookie = strings.TrimSpace(v)
	}
	if v, ok := cfg["proxy"].(string); ok && v != "" {
		s.client.SetProxyURL(v)
	}
	if v, ok := cfg["timeout"].(int); ok && v > 0 {
		s.client.SetTimeout(time.Duration(v) * time.Second)
	}
	return nil
}

// Search 执行搜索
func (s *ICPLishi) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	target = strings.TrimSpace(target)
	if target == "" || s.disabled {
		return nil, nil
	}
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}

	r := s.client.R().
		SetContext(ctx).
		SetHeader("Accept-Language", "zh-CN,zh;q=0.9").
		SetHeader("Referer", homepage+"/")
	if s.cookie != "" {
		r.SetHeader("Cookie", s.cookie)
	}
	// 路径段整体转义（备案号含中文与 "号"）。
	u := fmt.Sprintf(s.searchURL, url.PathEscape(target))
	resp, err := s.getWithRetry(ctx, r, u)
	if err != nil {
		return nil, fmt.Errorf("icplishi request: %w", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := strings.TrimSpace(resp.Header.Get("Location"))
		if location == "" {
			location = "(empty)"
		}
		return nil, fmt.Errorf("icplishi upstream unavailable: http %d redirect to %s", resp.StatusCode, location)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("icplishi http %d", resp.StatusCode)
	}
	html := resp.String()
	for _, m := range rateLimitMarks {
		if strings.Contains(html, m) {
			return nil, fmt.Errorf("icplishi rate-limit: %s (switch IP or configure cookie)", m)
		}
	}
	return parseICPLishi(html, target, cfg.MaxAssets)
}

func (s *ICPLishi) getWithRetry(ctx context.Context, first *req.Request, u string) (*req.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		r := first
		if attempt > 0 {
			r = s.client.R().
				SetContext(ctx).
				SetHeader("Accept-Language", "zh-CN,zh;q=0.9").
				SetHeader("Referer", homepage+"/")
			if s.cookie != "" {
				r.SetHeader("Cookie", s.cookie)
			}
		}
		resp, err := r.Get(u)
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

// parseICPLishi 解析备案页 HTML，抽出子备案号表里的每个根域名。
//
// 处理要点：
//   - 备案主体/类型来自第一张 table（td.th 标签行），作为 org / tag 附给每条域名。
//   - 子备案号列用 rowspan 跨行：只有分组首行带子备案号单元格，用 currentICP 记忆。
//   - 域名 <a> 与子备案号 <a> 同在 <td> 内，靠文本形态区分（备案号含 "ICP"/"备"，域名含 "."）。
//   - <a class="delete"> 为已注销备案域名，保留但打 "已注销" tag。
func parseICPLishi(html, query string, maxAssets int) ([]*models.Asset, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		return nil, fmt.Errorf("icplishi parse html: %w", err)
	}

	org, nature := extractSubject(doc)

	// 定位子备案号表：thead 里含 "备案域名" 表头的那张。
	var domainTable *goquery.Selection
	doc.Find("table").EachWithBreak(func(_ int, tbl *goquery.Selection) bool {
		head := tbl.Find("thead").Text()
		if strings.Contains(head, "备案域名") {
			domainTable = tbl
			return false
		}
		return true
	})
	if domainTable == nil {
		return nil, nil // 无子备案号表（未查到 / 页面改版），交回聚合层判空
	}

	seen := map[string]bool{}
	var out []*models.Asset
	currentICP := ""

	domainTable.Find("tbody tr").EachWithBreak(func(_ int, tr *goquery.Selection) bool {
		var (
			domain     string
			deleted    bool
			updateTime string
		)
		tr.Find("a").Each(func(_ int, a *goquery.Selection) {
			text := strings.TrimSpace(a.Text())
			if text == "" {
				return
			}
			if isICPNumber(text) {
				currentICP = text // rowspan 分组首行，更新当前子备案号
				return
			}
			if isDomainText(text) && domain == "" {
				domain = strings.ToLower(strings.TrimPrefix(text, "www."))
				if a.HasClass("delete") {
					deleted = true
				}
			}
		})
		if s := strings.TrimSpace(tr.Find("span").First().Text()); s != "" {
			updateTime = s
		}
		if domain == "" || !strings.Contains(domain, ".") {
			return true
		}
		key := currentICP + "|" + domain
		if seen[key] {
			return true
		}
		seen[key] = true

		tags := []string{"icplishi", "icp"}
		if nature != "" {
			tags = append(tags, "主体:"+nature)
		}
		if currentICP != "" {
			tags = append(tags, "备案号:"+rootICP(currentICP))
		}
		if deleted {
			tags = append(tags, "已注销")
		}

		a := models.NewAsset().
			WithDomain(domain).
			WithHost(domain).
			WithOrg(org).
			WithICP(currentICP).
			WithUpdateTime(updateTime).
			WithSource("icplishi").
			WithTags(tags...)
		a.Normalize()
		out = append(out, a)

		return !(maxAssets > 0 && len(out) >= maxAssets)
	})
	return out, nil
}

// extractSubject 从第一张表（备案类型 / 备案主体）取备案主体名与备案类型。
func extractSubject(doc *goquery.Document) (org, nature string) {
	doc.Find("td.th").Each(func(_ int, th *goquery.Selection) {
		label := strings.TrimSpace(th.Text())
		val := strings.TrimSpace(th.Next().Text())
		switch label {
		case "备案主体":
			org = val
		case "备案类型":
			nature = val
		}
	})
	return org, nature
}

// isICPNumber 判断文本是否为备案号（含 "ICP" 或 "备案/备"，且不含点分域名特征）。
func isICPNumber(text string) bool {
	if strings.Contains(text, ".") {
		return false
	}
	upper := strings.ToUpper(text)
	return strings.Contains(upper, "ICP") || strings.Contains(text, "备")
}

// isDomainText 判断文本是否像根域名：含点、无空格、无中文、非备案号。
func isDomainText(text string) bool {
	if text == "" || !strings.Contains(text, ".") || strings.ContainsAny(text, " \t") {
		return false
	}
	for _, r := range text {
		if r >= 0x4E00 && r <= 0x9FFF { // 含中文 → 不是域名
			return false
		}
	}
	return !isICPNumber(text)
}

// rootICP 从子备案号剥出主备案号：京ICP备10046444号-3 → 京ICP备10046444号。
func rootICP(icp string) string {
	if i := strings.LastIndex(icp, "-"); i > 0 {
		return icp[:i]
	}
	return icp
}
