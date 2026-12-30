package tianyancha_public

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	stdhtml "html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/projectdiscovery/gologger"
)

const (
	tycBase        = "https://www.tianyancha.com"
	tycCAPI        = "https://capi.tianyancha.com/cloud-tempest/web/searchCompanyV4"
	defaultUA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	defaultTimeout = 30 * time.Second
)

type TianyanchaPublic struct {
	*source.BaseSource
	client    *http.Client
	userAgent string
	proxy     string
	timeout   time.Duration
}

type companyResult struct {
	ID          string
	Name        string
	LegalPerson string
	Status      string
	CreditCode  string
	RegCapital  string
	Province    string
	City        string
	IsBranch    bool   // 天眼查 isBranch 字段：true=分公司
	OrgType     string // companyOrgType/orgType：组织类型（可能含"分公司"字样）
	Raw         string
}

// relationKind 是主公司与该结果的关系判定（基于搜索接口能给的字段，非精确股权）。
type relationKind string

const (
	relationPrimary relationKind = "primary" // 查询词本身（主公司）
	relationBranch  relationKind = "branch"  // 分公司（isBranch=1 或组织类型含"分公司"）
	relationRelated relationKind = "related" // 名称匹配的关联企业（无法从搜索接口精确认定为控股子公司）
)

// classifyRelation 判定结果与查询目标的关系。诚实边界：搜索接口只可靠区分
// "分公司"(isBranch)，区分不了"控股子公司"vs"同名关联企业"，故后两者统一归 related。
func classifyRelation(c companyResult, target string) relationKind {
	name := stripHighlights(c.Name)
	tgt := stripHighlights(target)
	if tgt != "" && name == tgt {
		return relationPrimary
	}
	if c.IsBranch || strings.Contains(c.OrgType, "分公司") || strings.HasSuffix(name, "分公司") {
		return relationBranch
	}
	return relationRelated
}

func NewTianyanchaPublic() *TianyanchaPublic {
	s := &TianyanchaPublic{
		BaseSource: source.NewBaseSource("tianyancha_public"),
		userAgent:  defaultUA,
		timeout:    defaultTimeout,
	}
	s.rebuildClient()
	return s
}

func (s *TianyanchaPublic) Accepts() []string { return []string{"company"} }

func (s *TianyanchaPublic) NeedsKey() bool { return false }

func (s *TianyanchaPublic) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	if v := stringValue(cfg, "user_agent"); v != "" {
		s.userAgent = v
	}
	if v := stringValue(cfg, "proxy"); v != "" {
		s.proxy = v
	}
	if n := intValue(cfg, "timeout"); n > 0 {
		s.timeout = time.Duration(n) * time.Second
	}
	s.rebuildClient()
	return nil
}

func (s *TianyanchaPublic) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, nil
	}
	cfg := &source.SearchConfig{MaxAssets: intValue(s.Config(), "max_assets")}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 20
	}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 20
	}
	_ = s.initVisitor(ctx)
	var errs []string
	companies, err := s.searchNSearch(ctx, target, cfg.MaxAssets)
	if len(companies) > 0 {
		return s.assetsFromCompanies(companies, cfg.MaxAssets, target), nil
	}
	if err != nil {
		errs = append(errs, err.Error())
	}
	companies, err = s.searchCAPI(ctx, target, cfg.MaxAssets)
	if len(companies) > 0 {
		return s.assetsFromCompanies(companies, cfg.MaxAssets, target), nil
	}
	if err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return nil, nil
}

func (s *TianyanchaPublic) rebuildClient() {
	jar, _ := cookiejar.New(nil)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = netx.DialContext
	if s.proxy != "" {
		if pu, err := url.Parse(s.proxy); err == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
	s.client = &http.Client{
		Timeout:   s.timeout,
		Jar:       jar,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *TianyanchaPublic) initVisitor(ctx context.Context) error {
	_, _, err := s.do(ctx, http.MethodGet, tycBase+"/", nil, map[string]string{
		"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	})
	return err
}

func (s *TianyanchaPublic) searchNSearch(ctx context.Context, target string, max int) ([]companyResult, error) {
	rawURL := tycBase + "/nsearch?key=" + url.QueryEscape(target)
	resp, body, err := s.do(ctx, http.MethodGet, rawURL, nil, map[string]string{
		"Accept":  "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Referer": tycBase + "/",
	})
	if err != nil {
		return nil, fmt.Errorf("tianyancha public nsearch request: %w", err)
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect {
		loc := resp.Header.Get("Location")
		if strings.Contains(loc, "/login") {
			return nil, fmt.Errorf("tianyancha public nsearch requires login: %s", loc)
		}
		return nil, fmt.Errorf("tianyancha public nsearch redirected: %s", loc)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tianyancha public nsearch http %d", resp.StatusCode)
	}
	htmlText := string(body)
	if strings.Contains(htmlText, "请输入中国大陆手机号") || strings.Contains(htmlText, "page\":\"/login\"") {
		return nil, fmt.Errorf("tianyancha public nsearch returned login page")
	}
	companies := parseCompaniesFromHTML(htmlText, target, max)
	if len(companies) == 0 {
		return nil, fmt.Errorf("tianyancha public nsearch returned no company data")
	}
	return companies, nil
}

func (s *TianyanchaPublic) searchCAPI(ctx context.Context, target string, max int) ([]companyResult, error) {
	payload, _ := json.Marshal(map[string]string{
		"key":      target,
		"pageNum":  "1",
		"pageSize": strconv.Itoa(max),
		"referer":  "search",
		"sortType": "0",
		"word":     target,
	})
	tycid := s.cookieValue("TYCID")
	headers := map[string]string{
		"Accept":       "application/json, text/plain, */*",
		"Content-Type": "application/json",
		"Origin":       tycBase,
		"Referer":      tycBase + "/nsearch?key=" + url.QueryEscape(target),
		"Version":      "TYC-Web",
	}
	if tycid != "" {
		headers["X-TYCID"] = tycid
	}
	resp, body, err := s.do(ctx, http.MethodPost, tycCAPI, bytes.NewReader(payload), headers)
	if err != nil {
		return nil, fmt.Errorf("tianyancha public capi request: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tianyancha public capi http %d", resp.StatusCode)
	}
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, fmt.Errorf("tianyancha public capi invalid json: %w", err)
	}
	companies := collectCompanies(root, target, max)
	if len(companies) > 0 {
		return companies, nil
	}
	state := jsonPathString(root, "state")
	message := jsonPathString(root, "message")
	isLogin := jsonPathString(root, "isLogin")
	if state != "" || message != "" {
		return nil, fmt.Errorf("tianyancha public capi blocked: state=%s isLogin=%s message=%s", state, isLogin, message)
	}
	return nil, fmt.Errorf("tianyancha public capi returned no company data")
}

func (s *TianyanchaPublic) do(ctx context.Context, method, rawURL string, body io.Reader, headers map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", s.userAgent)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return resp, nil, err
	}
	return resp, data, nil
}

func (s *TianyanchaPublic) cookieValue(name string) string {
	if s.client == nil || s.client.Jar == nil {
		return ""
	}
	u, _ := url.Parse(tycBase + "/")
	for _, c := range s.client.Jar.Cookies(u) {
		if strings.EqualFold(c.Name, name) {
			return c.Value
		}
	}
	return ""
}

func (s *TianyanchaPublic) assetsFromCompanies(companies []companyResult, max int, target string) []*models.Asset {
	seen := map[string]bool{}
	assets := make([]*models.Asset, 0, len(companies))
	var nPrimary, nBranch, nRelated int
	for _, c := range companies {
		key := c.ID
		if key == "" {
			key = c.Name
		}
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		rel := classifyRelation(c, target)
		switch rel {
		case relationPrimary:
			nPrimary++
		case relationBranch:
			nBranch++
		default:
			nRelated++
		}
		asset := models.NewAsset().
			WithTitle("[Tianyancha] "+c.Name).
			WithOrg(c.Name).
			WithSource(s.Name()).
			WithTags("company", "tianyancha", "public", string(rel)).
			WithRaw("company", c.Name).
			WithRaw("source_type", "tyc_public").
			WithRaw("relation", string(rel))
		if rel == relationBranch {
			asset.WithRaw("is_branch", "true")
		}
		if c.OrgType != "" {
			asset.WithRaw("org_type", c.OrgType)
		}
		if c.ID != "" {
			asset.WithURL(tycBase+"/company/"+c.ID).WithRaw("id", c.ID)
		}
		if c.LegalPerson != "" {
			asset.WithRaw("legal_person", c.LegalPerson)
		}
		if c.Status != "" {
			asset.WithRaw("status", c.Status)
		}
		if c.CreditCode != "" {
			asset.WithRaw("credit_code", c.CreditCode)
		}
		if c.RegCapital != "" {
			asset.WithRaw("reg_capital", c.RegCapital)
		}
		if c.Province != "" {
			asset.WithProvince(c.Province)
		}
		if c.City != "" {
			asset.WithCity(c.City)
		}
		if c.Raw != "" {
			asset.WithRaw("raw_json", c.Raw)
		}
		assets = append(assets, asset)
		if len(assets) >= max {
			break
		}
	}
	gologger.Info().Msgf("【TYC-Public】%s：主公司 %d / 分公司 %d / 关联企业 %d（关联企业为名称匹配，非精确控股）", target, nPrimary, nBranch, nRelated)
	return assets
}

func parseCompaniesFromHTML(htmlText, target string, max int) []companyResult {
	var companies []companyResult
	if next := extractNextData(htmlText); next != "" {
		var root any
		if json.Unmarshal([]byte(next), &root) == nil {
			companies = append(companies, collectCompanies(root, target, max)...)
		}
	}
	if len(companies) >= max {
		return companies[:max]
	}
	linkRe := regexp.MustCompile(`(?is)<a[^>]+href=["'](?:https://www\.tianyancha\.com)?/company/(\d+)["'][^>]*>(.*?)</a>`)
	for _, m := range linkRe.FindAllStringSubmatch(htmlText, -1) {
		name := cleanText(m[2])
		if name == "" {
			continue
		}
		companies = append(companies, companyResult{ID: m[1], Name: name})
		if len(companies) >= max {
			break
		}
	}
	return dedupeCompanies(companies, max)
}

func extractNextData(htmlText string) string {
	re := regexp.MustCompile(`(?is)<script\s+id=["']__NEXT_DATA__["']\s+type=["']application/json["']>(.*?)</script>`)
	m := re.FindStringSubmatch(htmlText)
	if len(m) < 2 {
		return ""
	}
	return stdhtml.UnescapeString(m[1])
}

func collectCompanies(root any, target string, max int) []companyResult {
	var out []companyResult
	walkJSON(root, target, max, &out)
	return dedupeCompanies(out, max)
}

func walkJSON(v any, target string, max int, out *[]companyResult) {
	if len(*out) >= max {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			walkJSON(item, target, max, out)
			if len(*out) >= max {
				return
			}
		}
	case map[string]any:
		if c, ok := companyFromMap(x, target); ok {
			*out = append(*out, c)
			if len(*out) >= max {
				return
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkJSON(x[k], target, max, out)
			if len(*out) >= max {
				return
			}
		}
	}
}

func companyFromMap(m map[string]any, target string) (companyResult, bool) {
	name := firstMapString(m, "companyName", "entName", "name", "title", "alias")
	id := firstMapString(m, "graphId", "gid", "cid", "companyId", "pid", "id")
	legal := firstMapString(m, "legalPersonName", "legalPerson", "legalPersonNameWithLink", "legalPersonNameRaw")
	status := firstMapString(m, "regStatus", "status", "openStatus")
	credit := firstMapString(m, "creditCode", "creditCodeAll", "taxNo")
	capital := firstMapString(m, "regCapital", "regCapitalAmount", "regCapitalStr")
	province := firstMapString(m, "base", "province")
	city := firstMapString(m, "city")
	if name == "" {
		return companyResult{}, false
	}
	if id != "" && !isNumeric(id) {
		return companyResult{}, false
	}
	if legal == "" && status == "" && credit == "" && capital == "" {
		return companyResult{}, false
	}
	plainName := stripHighlights(name)
	plainTarget := stripHighlights(target)
	if plainTarget != "" && !strings.Contains(plainName, plainTarget) && !strings.Contains(plainTarget, plainName) && id == "" {
		return companyResult{}, false
	}
	orgType := firstMapString(m, "companyOrgType", "orgType", "companyType")
	isBranch := mapBool(m, "isBranch") || strings.Contains(orgType, "分公司") || strings.HasSuffix(plainName, "分公司")
	raw, _ := json.Marshal(m)
	if len(raw) > 4000 {
		raw = raw[:4000]
	}
	return companyResult{ID: id, Name: plainName, LegalPerson: stripHighlights(legal), Status: status, CreditCode: credit, RegCapital: capital, Province: province, City: city, IsBranch: isBranch, OrgType: orgType, Raw: string(raw)}, true
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// mapBool 读取 map 里的布尔字段，兼容 true/false、1/0、"1"/"true"。
func mapBool(m map[string]any, key string) bool {
	switch v := m[key].(type) {
	case bool:
		return v
	case float64:
		return v != 0
	case json.Number:
		return v.String() != "0" && v.String() != ""
	case string:
		s := strings.TrimSpace(strings.ToLower(v))
		return s == "1" || s == "true"
	default:
		return false
	}
}

func dedupeCompanies(companies []companyResult, max int) []companyResult {
	seen := map[string]bool{}
	out := make([]companyResult, 0, len(companies))
	for _, c := range companies {
		key := c.ID
		if key == "" {
			key = c.Name
		}
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
		if len(out) >= max {
			break
		}
	}
	return out
}

func firstMapString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := anyString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func jsonPathString(root any, path string) string {
	cur := root
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[part]
	}
	return anyString(cur)
}

func anyString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	default:
		return ""
	}
}

func stripHighlights(s string) string {
	s = strings.ReplaceAll(s, "<em>", "")
	s = strings.ReplaceAll(s, "</em>", "")
	s = strings.ReplaceAll(s, "⌈", "")
	s = strings.ReplaceAll(s, "⌋", "")
	return cleanText(s)
}

func cleanText(s string) string {
	tagRe := regexp.MustCompile(`(?is)<[^>]+>`)
	s = tagRe.ReplaceAllString(s, "")
	s = stdhtml.UnescapeString(s)
	return strings.Join(strings.Fields(s), " ")
}

func stringValue(cfg map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := cfg[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func intValue(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}
