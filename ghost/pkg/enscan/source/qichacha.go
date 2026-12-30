package enscansource

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/hquip/agent_ai/pkg/enscan/common/gologger"
	"github.com/hquip/agent_ai/pkg/models"
	ghostsource "github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

type qccCompanyResult struct {
	Name    string
	Key     string
	URL     string
	Status  string
	Snippet string
}

var (
	qccFirmIDRE  = regexp.MustCompile(`/firm/([^/?#]+)\.html`)
	qccDomainRE  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|co|gov|edu|app|cc|top|xyz|tech|site|shop|info|biz|me|tv|cloud|com\.cn|net\.cn|org\.cn)\b`)
	qccICPRe     = regexp.MustCompile(`[\p{Han}A-Za-z]{0,8}ICP备\d+号(?:-\d+)?`)
	qccEmailRE   = regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`)
	qccPhoneRE   = regexp.MustCompile(`(?:\+?86[- ]?)?(?:1[3-9]\d{9}|0\d{2,3}[- ]?\d{7,8})`)
	qccStatusRE  = regexp.MustCompile(`(存续|在业|开业|正常|迁出|注销|吊销|停业|清算|歇业|关闭|撤销|经营异常|严重违法失信)`)
	qccBlockedRE = regexp.MustCompile(`(验证|安全验证|访问过于频繁|请输入验证码|人机验证|登录后查看更多)`)
)

func (s *CompanySource) searchQichacha(ctx context.Context, target string, cfg *ghostsource.SearchConfig) ([]*models.Asset, error) {
	// 显式告知：qcc 是 HTML 爬虫(正则抠详情页文本)，无结构化 holds/invest 接口，
	// 不支持股权穿透。用户若配了 equity_depth>=2 会被静默忽略——这里打一次可见 warn，
	// 避免误以为穿透已生效。真要对企查查穿透需另写详情页"对外投资/控股企业"板块的爬虫。
	if s.equityDepth() >= 2 {
		gologger.Warning().Msg("[equity] qichacha(qcc) 源为 HTML 爬虫，不支持股权穿透(equity_depth 被忽略)；如需子公司穿透请改用 aiqicha/tianyancha 源")
	}
	maxAssets := cfg.MaxAssets
	if maxAssets <= 0 {
		maxAssets = 200
	}
	searchURL := "https://www.qcc.com/web/search?key=" + url.QueryEscape(target)
	body, err := s.qccGet(ctx, searchURL, "https://www.qcc.com/")
	if err != nil {
		return nil, err
	}
	if qccBlockedRE.MatchString(body) {
		return nil, fmt.Errorf("qichacha requires a valid cookie or human verification")
	}

	maxCompanies := s.configInt("max_companies", 1)
	if maxCompanies <= 0 {
		maxCompanies = 1
	}
	companies := parseQCCCompanies(body, maxCompanies)
	if len(companies) == 0 {
		return nil, nil
	}

	fields := s.fields(cfg)
	seen := make(map[string]struct{})
	assets := make([]*models.Asset, 0, len(companies))
	fetchDetail := !s.configBool("skip_detail")

	for _, company := range companies {
		if ctx.Err() != nil {
			return assets, ctx.Err()
		}
		addAsset(&assets, seen, s.qccCompanyAsset(company), maxAssets)
		if !fetchDetail || company.URL == "" || len(assets) >= maxAssets {
			continue
		}
		detailBody, err := s.qccGet(ctx, company.URL, searchURL)
		if err != nil {
			continue
		}
		for _, asset := range s.qccDetailAssets(company, detailBody, fields) {
			addAsset(&assets, seen, asset, maxAssets)
			if len(assets) >= maxAssets {
				break
			}
		}
	}
	return assets, nil
}

func (s *CompanySource) qccGet(ctx context.Context, targetURL, referer string) (string, error) {
	timeout := time.Duration(s.configInt("timeout", 60)) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	client := req.C().SetTimeout(timeout)
	client.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
	client.SetTLSFingerprintChrome()
	if proxy := s.configString("proxy", ""); proxy != "" {
		client.SetProxyURL(proxy)
	}

	req := client.R().SetContext(ctx)
	req.SetHeader("User-Agent", s.configString("user_agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"))
	req.SetHeader("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7")
	req.SetHeader("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.SetHeader("Referer", referer)
	if cookie := s.qccCookie(); cookie != "" {
		req.SetHeader("Cookie", cookie)
	}
	if tid := s.configString("qcctid", s.configString("qcc_tid", "")); tid != "" {
		req.SetHeader("Qcc-Tid", tid)
		req.SetHeader("X-Requested-With", "XMLHttpRequest")
	}
	resp, err := req.Get(targetURL)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("qichacha status %d", resp.StatusCode)
	}
	return resp.String(), nil
}

func (s *CompanySource) qccCookie() string {
	cfg := s.Config()
	cookie := stringValue(cfg, "cookie", "key", "qcc_cookie")
	if cookie != "" {
		return cookie
	}
	if nested, ok := cfg["cookies"].(map[string]any); ok {
		return stringValue(nested, "qcc", "qichacha")
	}
	return ""
}

func parseQCCCompanies(body string, max int) []qccCompanyResult {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	results := make([]qccCompanyResult, 0, max)
	doc.Find(`a[href*="/firm/"]`).EachWithBreak(func(i int, a *goquery.Selection) bool {
		href, ok := a.Attr("href")
		if !ok {
			return true
		}
		fullURL := qccAbsURL(href)
		key := qccFirmKey(fullURL)
		if key == "" || fullURL == "" {
			return true
		}
		if _, ok := seen[key]; ok {
			return true
		}
		name := qccCleanText(firstSelectionAttr(a, "title", "data-original-title"))
		if name == "" {
			name = qccCleanText(a.Text())
		}
		if name == "" || strings.Contains(name, "企查查") {
			return true
		}
		snippet := qccNearbyText(a)
		results = append(results, qccCompanyResult{
			Name:    name,
			Key:     key,
			URL:     fullURL,
			Status:  qccFirstMatch(qccStatusRE, snippet),
			Snippet: snippet,
		})
		seen[key] = struct{}{}
		return len(results) < max
	})
	return results
}

func (s *CompanySource) qccCompanyAsset(company qccCompanyResult) *models.Asset {
	asset := models.NewAsset().
		WithTitle("[QCC] "+company.Name).
		WithURL(company.URL).
		WithSource(s.Name()).
		WithTags("company", "enscan", "qcc").
		WithRaw("company", company.Name).
		WithRaw("pid", company.Key).
		WithRaw("qcc_url", company.URL).
		WithRaw("source_type", "qcc")
	if company.Status != "" {
		asset.WithRaw("status", company.Status)
	}
	if company.Snippet != "" {
		asset.WithRaw("snippet", company.Snippet)
	}
	return asset
}

func (s *CompanySource) qccDetailAssets(company qccCompanyResult, body string, fields []string) []*models.Asset {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil
	}
	visible := qccCleanText(doc.Text())
	assets := make([]*models.Asset, 0)
	if qccFieldEnabled(fields, "enterprise_info") || qccFieldEnabled(fields, "icp") {
		for _, domain := range qccUnique(qccDomainRE.FindAllString(visible, -1)) {
			domain = strings.ToLower(domain)
			if !qccValidDomain(domain) {
				continue
			}
			asset := models.NewAsset().
				WithTitle("[QCC Domain] "+domain).
				WithHost(domain).
				WithDomain(domain).
				WithURL(normalizeURL(domain)).
				WithSource(s.Name()).
				WithTags("domain", "enscan", "qcc").
				WithRaw("company", company.Name).
				WithRaw("pid", company.Key).
				WithRaw("field", "domain").
				WithRaw("qcc_url", company.URL).
				WithRaw("source_type", "qcc")
			asset.Normalize()
			assets = append(assets, asset)
		}
	}
	if qccFieldEnabled(fields, "icp") {
		for _, icp := range qccUnique(qccICPRe.FindAllString(visible, -1)) {
			assets = append(assets, models.NewAsset().
				WithTitle("[QCC ICP] "+icp).
				WithICP(icp).
				WithSource(s.Name()).
				WithTags("icp", "enscan", "qcc").
				WithRaw("company", company.Name).
				WithRaw("pid", company.Key).
				WithRaw("field", "icp").
				WithRaw("qcc_url", company.URL).
				WithRaw("source_type", "qcc"))
		}
	}
	if qccFieldEnabled(fields, "enterprise_info") {
		for _, email := range qccUnique(qccEmailRE.FindAllString(visible, -1)) {
			assets = append(assets, models.NewAsset().
				WithTitle("[QCC Email] "+email).
				WithSource(s.Name()).
				WithTags("email", "enscan", "qcc").
				WithRaw("company", company.Name).
				WithRaw("pid", company.Key).
				WithRaw("field", "email").
				WithRaw("email", email).
				WithRaw("qcc_url", company.URL).
				WithRaw("source_type", "qcc"))
		}
		for _, phone := range qccUnique(qccPhoneRE.FindAllString(visible, -1)) {
			assets = append(assets, models.NewAsset().
				WithTitle("[QCC Phone] "+phone).
				WithSource(s.Name()).
				WithTags("phone", "enscan", "qcc").
				WithRaw("company", company.Name).
				WithRaw("pid", company.Key).
				WithRaw("field", "phone").
				WithRaw("phone", phone).
				WithRaw("qcc_url", company.URL).
				WithRaw("source_type", "qcc"))
		}
	}
	return assets
}

func qccAbsURL(href string) string {
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	parsed, err := url.Parse(href)
	if err != nil {
		return ""
	}
	base, _ := url.Parse("https://www.qcc.com")
	return base.ResolveReference(parsed).String()
}

func qccFirmKey(rawURL string) string {
	m := qccFirmIDRE.FindStringSubmatch(rawURL)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

func qccNearbyText(sel *goquery.Selection) string {
	current := sel
	best := qccCleanText(sel.Text())
	for i := 0; i < 5; i++ {
		current = current.Parent()
		if current.Length() == 0 {
			break
		}
		text := qccCleanText(current.Text())
		if len(text) > len(best) && len(text) < 3000 {
			best = text
		}
	}
	return best
}

func qccCleanText(raw string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(raw, "\u00a0", " ")), " ")
}

func firstSelectionAttr(sel *goquery.Selection, keys ...string) string {
	for _, key := range keys {
		if value, ok := sel.Attr(key); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func qccFirstMatch(re *regexp.Regexp, raw string) string {
	m := re.FindString(raw)
	return strings.TrimSpace(m)
}

func qccUnique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, value)
	}
	return out
}

func qccFieldEnabled(fields []string, field string) bool {
	if len(fields) == 0 {
		return true
	}
	return contains(fields, field)
}

func qccValidDomain(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || !strings.Contains(domain, ".") {
		return false
	}
	blocked := []string{"qcc.com", "qichacha.com", "qcc-static.com"}
	for _, item := range blocked {
		if domain == item || strings.HasSuffix(domain, "."+item) {
			return false
		}
	}
	return true
}
