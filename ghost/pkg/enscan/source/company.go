package enscansource

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/hquip/agent_ai/pkg/enscan/common"
	"github.com/hquip/agent_ai/pkg/enscan/common/gologger"
	enscaniface "github.com/hquip/agent_ai/pkg/enscan/interface"
	"github.com/hquip/agent_ai/pkg/enscan/internal/aiqicha"
	"github.com/hquip/agent_ai/pkg/enscan/internal/tianyancha"
	"github.com/hquip/agent_ai/pkg/models"
	ghostsource "github.com/hquip/agent_ai/pkg/source"
	"github.com/tidwall/gjson"
)

type CompanySource struct {
	*ghostsource.BaseSource
	kind string
}

func NewAiqicha() *CompanySource {
	return newCompanySource("aiqicha", "aqc")
}

func NewTianyancha() *CompanySource {
	return newCompanySource("tianyancha", "tyc")
}

func NewQichacha() *CompanySource {
	return newCompanySource("qichacha", "qcc")
}

func newCompanySource(name, kind string) *CompanySource {
	return &CompanySource{BaseSource: ghostsource.NewBaseSource(name), kind: kind}
}

func (s *CompanySource) Accepts() []string {
	return []string{"company"}
}

func (s *CompanySource) NeedsKey() bool {
	return false
}

func (s *CompanySource) SetConfig(cfg map[string]any) error {
	return s.BaseSource.SetConfig(cfg)
}

func (s *CompanySource) Search(ctx context.Context, target string, opts ...ghostsource.SearchOption) ([]*models.Asset, error) {
	if strings.TrimSpace(target) == "" {
		return nil, nil
	}

	cfg := &ghostsource.SearchConfig{MaxAssets: s.configInt("max_assets", 200)}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 200
	}
	if s.kind == "qcc" {
		return s.searchQichacha(ctx, target, cfg)
	}

	op := s.options(target)
	scanner, err := s.scanner(op)
	if err != nil {
		return nil, err
	}

	pid := s.configString("company_id", "")
	company := target
	var seed []gjson.Result
	if pid == "" {
		seed, err = scanner.AdvanceFilter(target)
		if err != nil {
			return nil, err
		}
		if len(seed) == 0 {
			return nil, nil
		}
		// 自动降噪 1：剔除注销/吊销/清算的空壳公司（company_exclude_dead，默认开）。
		// 例：搜"小米"混进来的"某地小米食品加工厂(已注销)"直接过滤。
		if s.configBoolDefault("company_exclude_dead", true) {
			seed = filterAliveSeed(seed)
			if len(seed) == 0 {
				return nil, nil
			}
		}
		// 自动降噪 2：若候选里存在名字与输入完全相等的公司，则只保留精确匹配那几家。
		// 例：输入全称"小米科技有限责任公司"→ 只中那一家；只输入"小米"→ 无精确命中，
		// 退回下面的 max_companies 模糊行为，不改变既有语义。
		if exact := filterExactNameSeed(seed, target); len(exact) > 0 {
			seed = exact
		}
		maxCompanies := s.configInt("max_companies", 1)
		if maxCompanies <= 0 || maxCompanies > len(seed) {
			maxCompanies = len(seed)
		}
		seed = seed[:maxCompanies]
	} else {
		seed = []gjson.Result{gjson.Parse(fmt.Sprintf(`{"pid":%q,"name":%q}`, pid, target))}
	}

	fields := s.fields(cfg)
	seen := make(map[string]struct{})
	var assets []*models.Asset
	var errs []string

	for _, item := range seed {
		if ctx.Err() != nil {
			return assets, ctx.Err()
		}
		pid = firstString(item, "pid", "id", "gid", "graphId", "companyId", "entityId")
		if pid == "" {
			errs = append(errs, "missing company id")
			continue
		}
		company = firstString(item, "entName", "name", "companyName", "title", "matchName")
		if company == "" {
			company = target
		}
		op.CompanyID = pid
		base, enMap := scanner.GetCompanyBaseInfoById(pid)

		if contains(fields, "enterprise_info") {
			asset := s.enterpriseAsset(company, pid, item, base)
			addAsset(&assets, seen, asset, cfg.MaxAssets)
		}

		for _, field := range fields {
			if field == "enterprise_info" || len(assets) >= cfg.MaxAssets {
				continue
			}
			em := enMap[field]
			if em == nil {
				continue
			}
			pageAssets, pageErrs := s.fetchField(ctx, scanner, pid, company, field, em, cfg.MaxAssets-len(assets))
			errs = append(errs, pageErrs...)
			for _, asset := range pageAssets {
				addAsset(&assets, seen, asset, cfg.MaxAssets)
			}
		}

		// 股权穿透：equity_depth>=2 时，从主公司递归查控股子公司（含比例/层级），
		// 并按需采集子公司 ICP 域名（自动进入 rootsFromAssets 采集链）。
		if s.equityDepth() >= 2 && len(assets) < cfg.MaxAssets {
			penErrs := s.penetrateEquity(ctx, scanner, enMap, pid, company, &assets, seen, cfg.MaxAssets)
			errs = append(errs, penErrs...)
		}
	}

	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	if len(assets) == 0 && len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return assets, nil
}

func (s *CompanySource) scanner(op *common.ENOptions) (enscaniface.ENScan, error) {
	switch s.kind {
	case "aqc":
		return &aiqicha.AQC{Options: op}, nil
	case "tyc":
		return &tianyancha.TYC{Options: op}, nil
	default:
		return nil, fmt.Errorf("unknown enscan source kind %q", s.kind)
	}
}

// Candidate 是公司名模糊搜索返回的一条候选，用于「先预览再精准采集」：
// 只列身份字段（法人/信用代码/注册资本/状态），不触发资产采集，几乎不触发风控。
type Candidate struct {
	Pid        string `json:"pid"`         // 公司唯一 id（天眼查/爱企查各自体系）
	Name       string `json:"name"`        // 公司全称
	LegalName  string `json:"legal_name"`  // 法定代表人
	CreditCode string `json:"credit_code"` // 统一社会信用代码
	RegCapital string `json:"reg_capital"` // 注册资本
	Status     string `json:"status"`      // 经营状态（存续/注销/吊销…）
	EstDate    string `json:"est_date"`    // 成立日期
	Alive      bool   `json:"alive"`       // 是否非注销/吊销（供前端置灰）
}

// Candidates 只做模糊搜索并抽取候选身份字段，不采集任何资产。
// qcc（HTML 爬虫）不支持，直接返回错误由上层提示改用 aqc/tyc。
func (s *CompanySource) Candidates(ctx context.Context, keyword string) ([]Candidate, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, nil
	}
	if s.kind == "qcc" {
		return nil, fmt.Errorf("qichacha(qcc) 为 HTML 爬虫，不支持公司候选预览；请改用 aiqicha/tianyancha")
	}
	scanner, err := s.scanner(s.options(keyword))
	if err != nil {
		return nil, err
	}
	seed, err := scanner.AdvanceFilter(keyword)
	if err != nil {
		return nil, err
	}
	out := make([]Candidate, 0, len(seed))
	for _, item := range seed {
		pid := firstString(item, "pid", "id", "gid", "graphId", "companyId", "entityId")
		name := stripHighlight(firstString(item, "entName", "name", "companyName", "title", "matchName"))
		if pid == "" && name == "" {
			continue
		}
		status := firstString(item, "openStatus", "regStatus", "companyOrgType", "status")
		out = append(out, Candidate{
			Pid:        pid,
			Name:       name,
			LegalName:  stripHighlight(firstString(item, "legalPersonName", "legalPerson", "legal", "operName", "frname", "faRen")),
			CreditCode: firstString(item, "creditCode", "taxNo", "unifiedCode", "regNumber", "regNo"),
			RegCapital: firstString(item, "regCapital", "regCap", "registCapi", "regCapitalAmount"),
			Status:     status,
			EstDate:    firstString(item, "estiblishTime", "startDate", "establishTime", "fromTime", "esDate"),
			Alive:      isAliveStatus(status),
		})
	}
	return out, nil
}

// stripHighlight 去掉 AdvanceFilter 给命中关键词包裹的 ⌈⌋ 标记（见 aiqicha/tianyancha）。
func stripHighlight(s string) string {
	s = strings.ReplaceAll(s, "⌈", "")
	s = strings.ReplaceAll(s, "⌋", "")
	return strings.TrimSpace(s)
}

// deadStatusMarkers 判定"空壳/失效"公司的状态关键词（默认过滤掉这些）。
var deadStatusMarkers = []string{"注销", "吊销", "清算", "停业", "撤销", "已歇业"}

// isAliveStatus 状态串不含注销/吊销等关键词即视为存续（空状态按存续处理，避免误杀）。
func isAliveStatus(status string) bool {
	status = strings.TrimSpace(status)
	if status == "" {
		return true
	}
	for _, m := range deadStatusMarkers {
		if strings.Contains(status, m) {
			return false
		}
	}
	return true
}

// filterAliveSeed 过滤掉状态为注销/吊销/清算等的候选；全部被过滤则返回空切片。
func filterAliveSeed(seed []gjson.Result) []gjson.Result {
	out := seed[:0:0] // 新底层数组，不覆写入参
	for _, item := range seed {
		status := firstString(item, "openStatus", "regStatus", "companyOrgType", "status")
		if isAliveStatus(status) {
			out = append(out, item)
		}
	}
	return out
}

// filterExactNameSeed 返回名字（去高亮/空白后）与 target 完全相等的候选；无则返回 nil。
func filterExactNameSeed(seed []gjson.Result, target string) []gjson.Result {
	want := stripHighlight(target)
	if want == "" {
		return nil
	}
	var out []gjson.Result
	for _, item := range seed {
		name := stripHighlight(firstString(item, "entName", "name", "companyName", "title", "matchName"))
		if name != "" && name == want {
			out = append(out, item)
		}
	}
	return out
}

func (s *CompanySource) options(target string) *common.ENOptions {
	cfg := s.Config()
	conf := &common.ENConfig{}
	conf.UserAgent = s.configString("user_agent", "")
	conf.Cookies.Aiqicha = stringValue(cfg, "cookie", "key", "aiqicha_cookie", "aqc_cookie")
	conf.Cookies.Tianyancha = stringValue(cfg, "cookie", "key", "tianyancha_cookie", "tyc_cookie")
	conf.Cookies.Tycid = stringValue(cfg, "tycid", "tyc_id")
	conf.Cookies.AuthToken = stringValue(cfg, "auth_token", "tyc_auth_token")
	conf.Cookies.TycApiToken = stringValue(cfg, "tyc_api_token")
	conf.Cookies.Qcc = stringValue(cfg, "cookie", "key", "qcc_cookie")
	conf.Cookies.QccTid = stringValue(cfg, "qcctid", "qcc_tid")
	if nested, ok := cfg["cookies"].(map[string]any); ok {
		if conf.Cookies.Aiqicha == "" {
			conf.Cookies.Aiqicha = stringValue(nested, "aiqicha", "aqc")
		}
		if conf.Cookies.Tianyancha == "" {
			conf.Cookies.Tianyancha = stringValue(nested, "tianyancha", "tyc")
		}
		if conf.Cookies.Tycid == "" {
			conf.Cookies.Tycid = stringValue(nested, "tycid")
		}
		if conf.Cookies.AuthToken == "" {
			conf.Cookies.AuthToken = stringValue(nested, "auth_token")
		}
		if conf.Cookies.Qcc == "" {
			conf.Cookies.Qcc = stringValue(nested, "qcc", "qichacha")
		}
		if conf.Cookies.QccTid == "" {
			conf.Cookies.QccTid = stringValue(nested, "qcctid")
		}
	}

	timeoutMinutes := 1
	if timeout := s.configInt("timeout", 0); timeout > 60 {
		timeoutMinutes = (timeout + 59) / 60
	}
	return &common.ENOptions{
		KeyWord:   target,
		ScanType:  s.kind,
		GetField:  s.configStringSlice("fields", "field"),
		TimeOut:   timeoutMinutes,
		DelayTime: s.configInt("delay", 0),
		IsFast:    s.configBool("fast") || s.kind == "tyc",
		ENConfig:  conf,
	}
}

func (s *CompanySource) fetchField(ctx context.Context, scanner enscaniface.ENScan, pid, company, field string, em *common.EnsGo, remain int) ([]*models.Asset, []string) {
	if remain <= 0 {
		return nil, nil
	}
	maxPages := s.configInt("max_pages", 3)
	if maxPages <= 0 {
		maxPages = 1
	}
	var assets []*models.Asset
	var errs []string
	processed := int64(0)
	for page := 1; page <= maxPages && len(assets) < remain; page++ {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err().Error())
			break
		}
		info, err := scanner.GetInfoByPage(pid, page, em)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s page %d: %v", field, page, err))
			break
		}
		if len(info.Data) == 0 {
			break
		}
		for _, item := range info.Data {
			asset := s.resultAsset(company, pid, field, item)
			if asset != nil {
				assets = append(assets, asset)
			}
			processed++
			if len(assets) >= remain {
				break
			}
		}
		pageSize := info.Page
		if pageSize == 0 {
			pageSize = info.Size
		}
		if pageSize == 0 {
			pageSize = int64(len(info.Data))
		}
		if int64(len(info.Data)) < pageSize || (info.Total > 0 && processed >= info.Total) {
			break
		}
	}
	return assets, errs
}

func (s *CompanySource) enterpriseAsset(company, pid string, seed, base gjson.Result) *models.Asset {
	data := base
	if !data.Exists() || data.Raw == "" || data.Raw == "null" {
		data = seed
	}
	name := firstNonEmpty(company, firstString(data, "entName", "name", "companyName"))
	status := firstString(data, "openStatus", "regStatus")
	asset := models.NewAsset().
		WithTitle("[Company] "+name).
		WithSource(s.Name()).
		WithTags("company", "enscan", s.kind).
		WithRaw("company", name).
		WithRaw("pid", pid).
		WithRaw("source_type", s.kind)
	if status != "" {
		asset.WithRaw("status", status)
	}
	if phone := firstString(data, "telephone", "phoneNumber"); phone != "" {
		asset.WithRaw("phone", phone)
	}
	if email := firstString(data, "email"); email != "" {
		asset.WithRaw("email", email)
	}
	if credit := firstString(data, "taxNo", "creditCode"); credit != "" {
		asset.WithRaw("credit_code", credit)
	}
	if website := firstString(data, "website", "webSite", "homeSite"); website != "" {
		host := extractHost(website)
		asset.WithHost(host).WithDomain(host).WithURL(normalizeURL(website))
	}
	asset.Normalize()
	return asset
}

func (s *CompanySource) resultAsset(company, pid, field string, item gjson.Result) *models.Asset {
	switch field {
	case "icp":
		return s.icpAsset(company, pid, field, item)
	case "app":
		return s.appAsset(company, pid, field, item)
	case "wechat":
		return s.wechatAsset(company, pid, field, item)
	case "weibo":
		return s.weiboAsset(company, pid, field, item)
	case "bidding":
		return s.biddingAsset(company, pid, field, item)
	case "invest", "branch", "partner", "holds", "supplier", "stockchart":
		return s.companyRelationAsset(company, pid, field, item)
	default:
		return s.genericAsset(company, pid, field, item)
	}
}

func (s *CompanySource) icpAsset(company, pid, field string, item gjson.Result) *models.Asset {
	domain := firstString(item, "domain", "ym", "homeSite", "webSite", "website")
	if domain == "" {
		domain = firstString(item, "siteName", "webName")
	}
	host := extractHost(domain)
	icp := firstString(item, "icpNo", "liscense", "icp_num", "icpNum")
	asset := s.baseResultAsset(company, pid, field, item).
		WithTitle("[ICP] " + firstNonEmpty(host, domain)).
		WithHost(host).
		WithDomain(host).
		WithICP(icp).
		WithTags("icp")
	if u := normalizeURL(domain); u != "" {
		asset.WithURL(u)
	}
	asset.Normalize()
	return asset
}

func (s *CompanySource) appAsset(company, pid, field string, item gjson.Result) *models.Asset {
	name := firstString(item, "name", "filterName", "appName")
	asset := s.baseResultAsset(company, pid, field, item).
		WithTitle("[APP] "+name).
		WithTags("app", "mobile").
		WithProduct(name)
	if class := firstString(item, "classify", "classes"); class != "" {
		asset.WithRaw("category", class)
	}
	return asset
}

func (s *CompanySource) wechatAsset(company, pid, field string, item gjson.Result) *models.Asset {
	name := firstString(item, "wechatName", "title", "name")
	wechatID := firstString(item, "wechatId", "publicNum")
	asset := s.baseResultAsset(company, pid, field, item).
		WithTitle("[Wechat] " + name).
		WithTags("wechat")
	if wechatID != "" {
		asset.WithRaw("wechat_id", wechatID)
	}
	return asset
}

func (s *CompanySource) weiboAsset(company, pid, field string, item gjson.Result) *models.Asset {
	name := firstString(item, "nickname", "name")
	link := firstString(item, "weiboLink", "href")
	asset := s.baseResultAsset(company, pid, field, item).
		WithTitle("[Weibo] "+name).
		WithURL(link).
		WithTags("weibo", "social")
	return asset
}

func (s *CompanySource) biddingAsset(company, pid, field string, item gjson.Result) *models.Asset {
	title := firstString(item, "title", "projectName", "noticeTitle", "name")
	supplier := firstSupplier(item, "winner", "winnerName", "winningCompany", "bidWinner", "supplier", "supplierName", "bidderName")
	if supplier == "" || !isSoftwareSystemBidding(item) {
		return nil
	}
	tender := firstString(item, "tender", "purchaser", "buyer", "tenderer", "purchaseUnit")
	publishDate := firstString(item, "publishDate", "publishTime", "date", "noticeDate")
	district := firstString(item, "district", "area", "region")
	dataID := firstString(item, "dataId", "id")
	matched := strings.Join(matchedSoftwareSystemKeywords(item), ",")
	asset := s.baseResultAsset(company, pid, field, item).
		WithTitle("[Bidding Supplier] "+supplier+" - "+title).
		WithOrg(supplier).
		WithTags("bidding", "supplier", "software_supplier", "system_supplier").
		WithRaw("supplier", supplier).
		WithRaw("bidding_title", title).
		WithRaw("matched_keywords", matched)
	if tender != "" {
		asset.WithRaw("tender", tender)
	}
	if publishDate != "" {
		asset.WithUpdateTime(publishDate).WithRaw("publish_date", publishDate)
	}
	if district != "" {
		asset.WithRaw("district", district)
	}
	if dataID != "" {
		asset.WithRaw("data_id", dataID)
	}
	return asset
}

func (s *CompanySource) companyRelationAsset(company, pid, field string, item gjson.Result) *models.Asset {
	name := firstString(item, "entName", "name", "supplier", "supplier_name")
	if name == "" {
		name = item.String()
	}
	asset := s.baseResultAsset(company, pid, field, item).
		WithTitle("["+field+"] "+name).
		WithTags("company", field)
	if refPID := firstString(item, "pid", "id", "cid", "supplierId", "supplier_graphId"); refPID != "" {
		asset.WithRaw("related_pid", refPID)
	}
	// 控股/投资比例：aiqicha holds 用 proportion、invest 用 regRate；
	// tianyancha holds/invest 都用 percent。其余候选兜底（不同接口字段名不一）。
	if ratio := firstString(item, "proportion", "percent", "regRate", "investRate", "holdRate", "subRate", "ratio"); ratio != "" {
		asset.WithRaw("hold_ratio", normalizeRatio(ratio))
	}
	// 持股层级：holds 接口可能返回层级；没有则由穿透递归自行标记（见 penetrateEquity）。
	if level := firstString(item, "holdLevel", "level", "shareLevel", "holdingLevel"); level != "" {
		asset.WithRaw("hold_level", level)
	}
	// 子公司名称单列一份，便于前端/导出直接取用（related_pid 用于递归穿透）。
	if name != "" {
		asset.WithRaw("related_company", name)
	}
	return asset
}

// normalizeRatio 把 "50" / "50%" / "50.00%" 统一成带百分号的展示串；空或非数字原样返回。
func normalizeRatio(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasSuffix(raw, "%") {
		return raw
	}
	// 纯数字（含小数）补百分号；其它文本（如"实际控制"）原样保留。
	if _, err := strconv.ParseFloat(raw, 64); err == nil {
		return raw + "%"
	}
	return raw
}

// ratioToFloat 从展示串解析出 0~100 的数值用于阈值过滤；解析失败返回 -1（表示未知，不参与过滤）。
func ratioToFloat(raw string) float64 {
	raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	if raw == "" {
		return -1
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return -1
	}
	return v
}

// ---- 股权穿透配置 ----

// equityDepth 穿透层级：1=仅主公司(不穿透)，2=含二级子公司(默认)，3=含三级(孙公司)…
func (s *CompanySource) equityDepth() int {
	d := s.configInt("equity_depth", 2)
	if d < 1 {
		d = 1
	}
	if d > 5 { // 硬上限，防止误配置把请求量放大到失控
		d = 5
	}
	return d
}

// equityMinRatio 控股比例阈值(0~100)；低于此值的子公司被过滤。默认 50。
// 比例未知(接口没返回)的子公司默认保留(设 min<=0 可等价于不过滤)。
func (s *CompanySource) equityMinRatio() float64 {
	r := s.configFloat("equity_min_ratio", 50)
	if r < 0 {
		r = 0
	}
	if r > 100 {
		r = 100
	}
	return r
}

// equityCollect 是否把子公司资产(域名/APP/公众号等)产出为独立资产(默认 true，自动进采集链)。
func (s *CompanySource) equityCollect() bool {
	return s.configBoolDefault("equity_collect", true)
}

// equityCollectFields 穿透到子公司时要采集的资产类型(enMap key)。默认仅 icp(域名)。
// 可配置 equity_collect_fields: [icp, app, wechat, weibo] 让二级单位一并采 APP/公众号/微博。
// 仅保留该数据源 enMap 里真实存在的字段(如天眼查无 wechat 则自动跳过)。
func (s *CompanySource) equityCollectFields(enMap map[string]*common.EnsGo) []string {
	want := s.configStringSlice("equity_collect_fields", "equity_collect_field")
	if len(want) == 0 {
		want = []string{"icp"} // 向后兼容：默认只采域名
	}
	out := make([]string, 0, len(want))
	for _, f := range want {
		f = strings.TrimSpace(f)
		if f == "" || f == "holds" { // holds 是穿透本身，不作为采集字段
			continue
		}
		if enMap[f] != nil {
			out = append(out, f)
		} else {
			gologger.Debug().Msgf("[equity] 数据源 %s 不支持采集字段 %q，跳过", s.kind, f)
		}
	}
	return out
}

// maxSubsidiaries 穿透过程中累计处理的子公司数量上限(跨层共享)，防止请求爆炸/单源超时。默认 20。
func (s *CompanySource) maxSubsidiaries() int {
	n := s.configInt("max_subsidiaries", 20)
	if n <= 0 {
		n = 20
	}
	return n
}

// equityFailFast 穿透过程中连续多少次致命请求错误(风控/Cookie失效/断连)后中止穿透。默认 3。
// 设 <=0 关闭熔断(不推荐)。熔断是为避免 Cookie 中途失效后，仍对剩余每个子公司
// 重复发无效请求、反而加重目标风控——一旦确认在"被墙"，尽早收手返回已采资产。
func (s *CompanySource) equityFailFast() int {
	return s.configInt("equity_fail_fast", 3)
}

// equityKeepUnknownRatio 是否保留"比例未知"(接口没返回持股比例)的下级企业。默认 true(保留)。
// 设 false 进入严格模式：只保留比例已知且 >= min_ratio 的，滤掉未知比例的参股/董事关联，降噪。
func (s *CompanySource) equityKeepUnknownRatio() bool {
	return s.configBoolDefault("equity_keep_unknown_ratio", true)
}

// equityConcurrency 子公司资产采集(collectFields)的并发度。默认 1(串行，向后兼容)。
// 仅并发"子公司域名/APP/公众号采集"这步；holds/invest 的 BFS 查询始终串行(决定穿透拓扑)。
// 提速与风控是反向权衡：并发同时向多个子公司发请求会提高验证码/封禁命中率——
// 默认关闭，仅在确认目标风控宽松(或已挂高质量代理池)时手动调大。硬上限 8。
func (s *CompanySource) equityConcurrency() int {
	n := s.configInt("equity_concurrency", 1)
	if n < 1 {
		n = 1
	}
	if n > 8 {
		n = 8
	}
	return n
}

// penetrateDirections 返回穿透方向(指向下级企业的关系字段)。默认仅 holds(控股)。
// 开启 equity_penetrate_invest 后追加 invest(对外投资)——很多实体资产挂在参股/投资公司下。
// 仅返回该数据源 enMap 真实存在的方向。partner(股东)/branch(分支)方向不同，不纳入穿透。
func (s *CompanySource) penetrateDirections(enMap map[string]*common.EnsGo) []string {
	dirs := make([]string, 0, 2)
	if enMap["holds"] != nil {
		dirs = append(dirs, "holds")
	}
	if s.configBoolDefault("equity_penetrate_invest", false) && enMap["invest"] != nil {
		dirs = append(dirs, "invest")
	}
	return dirs
}

// isBlockingError 判断一次 fetchField 错误是否属于"被拦截"类致命错误(应计入熔断)，
// 区别于偶发的单页解析失败/超时。命中任一数据源的风控/失效/断连特征串即为 true。
func isBlockingError(msg string) bool {
	markers := []string{
		"请求被拦截或断连", // aiqicha 空响应哨兵(见 aiqicha.GetInfoByPage)
		"验证码",      // 图形/滑动验证码风控
		"wappass",  // 百度验证码跳转域
		"captcha",
		"更新Cookie", // Cookie 失效提示
		"Cookie失效",
		"Cookie有问题",
		"安全验证",
		"ip被禁止", // 403 IP 封禁
		"429",   // TYC 频控
		"nologin",
		"未登录",
	}
	for _, m := range markers {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// penetrateEquity 从 rootPID 出发递归查控股子公司，按比例过滤，逐层标记层级，
// 并在 equity_collect 时采集子公司 ICP 域名。严格尊重 ctx；子公司总数受 maxSubsidiaries 封顶。
// 连续 equityFailFast 次致命请求错误(风控/Cookie失效/断连)会熔断，返回已采资产并附中文说明。
func (s *CompanySource) penetrateEquity(ctx context.Context, scanner enscaniface.ENScan, enMap map[string]*common.EnsGo, rootPID, rootCompany string, assets *[]*models.Asset, seen map[string]struct{}, maxAssets int) []string {
	directions := s.penetrateDirections(enMap) // 穿透方向：holds(+可选 invest)
	if len(directions) == 0 {                  // 该数据源没有任何指向下级的关系接口，无法穿透
		return nil
	}
	minRatio := s.equityMinRatio()
	keepUnknown := s.equityKeepUnknownRatio()
	collect := s.equityCollect()
	collectFields := s.equityCollectFields(enMap) // 子公司要采的资产类型(默认 icp)
	budget := s.maxSubsidiaries()
	maxDepth := s.equityDepth()
	failFast := s.equityFailFast()
	concurrency := s.equityConcurrency() // 子公司采集并发度(默认1串行)

	var errs []string
	processed := 0
	consecutiveFails := 0                       // 连续致命请求错误计数；命中非致命(成功)即清零
	visited := map[string]struct{}{rootPID: {}} // 防环：同一 pid 不重复穿透

	// tripCheck 累计/清零连续致命错误计数，返回是否已达熔断阈值。
	tripCheck := func(newErrs []string) bool {
		blocking := false
		for _, e := range newErrs {
			if isBlockingError(e) {
				blocking = true
				break
			}
		}
		if blocking {
			consecutiveFails++
		} else {
			consecutiveFails = 0
		}
		return failFast > 0 && consecutiveFails >= failFast
	}
	// tripMsg 生成熔断说明并打可见 warn；调用点 return append(errs, tripMsg())。
	tripMsg := func() string {
		m := fmt.Sprintf("[equity] 连续 %d 次穿透请求被拦截(风控/Cookie失效/断连)，已熔断中止，返回已采到的 %d 条资产；建议换 IP / 更新 Cookie / 降低频率后重试",
			consecutiveFails, len(*assets))
		gologger.Warning().Msg(m)
		return m
	}

	// 逐层 BFS：frontier 是"当前层待穿透的公司(pid,name,level)"。
	type node struct {
		pid, name string
		level     int
	}
	frontier := []node{{pid: rootPID, name: rootCompany, level: 1}}

	for depth := 1; depth < maxDepth; depth++ {
		if ctx.Err() != nil || processed >= budget || len(*assets) >= maxAssets {
			break
		}
		var next []node
		for _, parent := range frontier {
			if ctx.Err() != nil || processed >= budget || len(*assets) >= maxAssets {
				break
			}
			// 查该父公司指向下级的企业列表(holds 控股 +可选 invest 投资)，合并后统一过滤穿透。
			childLevel := parent.level + 1
			var subs []*models.Asset
			for _, dir := range directions {
				if len(subs) >= budget-processed {
					break
				}
				dirSubs, dirErrs := s.fetchField(ctx, scanner, parent.pid, parent.name, dir, enMap[dir], budget-processed)
				errs = append(errs, dirErrs...)
				if tripCheck(dirErrs) { // 任一方向查询被拦截：连续达阈值则熔断
					return append(errs, tripMsg())
				}
				subs = append(subs, dirSubs...)
			}
			// 过滤统计：用于识别"holds 有数据却被比例阈值全部滤空"的异常
			// （典型症状：某数据源的比例字段是小数 0.5 而非百分比 50，被 min_ratio 误判）。
			kept, filtered := 0, 0
			var maxSeenRatio float64 = -1
			// Phase A(串行)：过滤 + 产出控股关系资产 + 维护 BFS 状态，收集"待采子公司"到 toCollect。
			// 采集本身放到 Phase B 统一执行(可并发)，避免在此处并发改动 assets/seen/visited/next。
			type collectTarget struct {
				pid, name, ratio string
				level            int
			}
			var toCollect []collectTarget
			for _, sub := range subs {
				if ctx.Err() != nil || processed >= budget || len(*assets) >= maxAssets {
					break
				}
				// 比例过滤：已知且低于阈值则跳过；未知(-1)按 keepUnknown 决定保留/滤除。
				ratioF := ratioToFloat(sub.Raw["hold_ratio"])
				if ratioF > maxSeenRatio {
					maxSeenRatio = ratioF
				}
				if ratioF >= 0 && ratioF < minRatio {
					filtered++
					continue
				}
				if ratioF < 0 && !keepUnknown { // 严格模式：滤掉未知比例的参股/董事关联
					filtered++
					continue
				}
				kept++
				// 层级由穿透过程标记，覆盖接口可能缺失/不一致的 hold_level。
				sub.WithRaw("hold_level", strconv.Itoa(childLevel))
				sub.WithRaw("parent_company", parent.name)
				addAsset(assets, seen, sub, maxAssets)

				subPID := sub.Raw["related_pid"]
				subName := sub.Raw["related_company"]
				if subPID == "" {
					continue
				}
				if _, dup := visited[subPID]; dup {
					continue
				}
				visited[subPID] = struct{}{}
				processed++

				if collect {
					toCollect = append(toCollect, collectTarget{pid: subPID, name: subName, ratio: sub.Raw["hold_ratio"], level: childLevel})
				}
				// 收集到下一层待穿透(仅当还要更深)。
				if childLevel < maxDepth {
					next = append(next, node{pid: subPID, name: subName, level: childLevel})
				}
			}

			// Phase B：采集每个待采子公司的资产(域名/APP/公众号/微博…按 equity_collect_fields)。
			// concurrency==1 串行；>1 时对子公司并发采集(holds/invest 查询仍串行，只并发这步)。
			// 采集结果按 toCollect 原始顺序 merge 回主 assets，保证 failFast 计数在串行 merge 下确定。
			type collectResult struct {
				subAssets []*models.Asset
				errs      []string
				blocking  bool
			}
			if collect && len(toCollect) > 0 && len(*assets) < maxAssets {
				// fetchOne 采集单个子公司的所有 collectFields，返回聚合结果(不触碰共享状态)。
				fetchOne := func(t collectTarget) collectResult {
					var r collectResult
					for _, field := range collectFields {
						em := enMap[field]
						if em == nil {
							continue
						}
						fa, fe := s.fetchField(ctx, scanner, t.pid, t.name, field, em, maxAssets)
						r.errs = append(r.errs, fe...)
						for _, e := range fe {
							if isBlockingError(e) {
								r.blocking = true
							}
						}
						for _, a := range fa {
							a.WithRaw("hold_level", strconv.Itoa(t.level)).
								WithRaw("hold_ratio", t.ratio).
								WithRaw("parent_company", parent.name)
							r.subAssets = append(r.subAssets, a)
						}
					}
					return r
				}

				results := make([]collectResult, len(toCollect))
				if concurrency <= 1 {
					for i, t := range toCollect {
						if ctx.Err() != nil || len(*assets) >= maxAssets {
							break
						}
						results[i] = fetchOne(t)
						// 串行模式：即时 merge + 熔断，保持与旧行为一致(尽早收手)。
						for _, a := range results[i].subAssets {
							addAsset(assets, seen, a, maxAssets)
						}
						errs = append(errs, results[i].errs...)
						if tripCheck(results[i].errs) {
							return append(errs, tripMsg())
						}
					}
				} else {
					// 并发模式：信号量限流，各子公司独立采集(不共享状态)，全部完成后按序 merge。
					sem := make(chan struct{}, concurrency)
					var wg sync.WaitGroup
					for i, t := range toCollect {
						if ctx.Err() != nil {
							break
						}
						wg.Add(1)
						sem <- struct{}{}
						go func(idx int, tgt collectTarget) {
							defer wg.Done()
							defer func() { <-sem }()
							results[idx] = fetchOne(tgt)
						}(i, t)
					}
					wg.Wait()
					// 按 toCollect 原始顺序 merge，failFast 计数确定；命中阈值即中止。
					for i := range results {
						for _, a := range results[i].subAssets {
							addAsset(assets, seen, a, maxAssets)
						}
						errs = append(errs, results[i].errs...)
						if tripCheck(results[i].errs) {
							return append(errs, tripMsg())
						}
					}
				}
			}

			// 异常暴露：holds 返回了子公司但全部被比例阈值滤掉，且被滤掉的最高比例
			// 仍 <1（说明该源比例很可能是小数 0.5=50% 而非百分比 50），几乎必是格式误判。
			// 追加可见 warn，让真机跑一次就能定位，而不是静默得到空控股表。
			if kept == 0 && filtered > 0 && maxSeenRatio >= 0 && maxSeenRatio < 1 {
				msg := fmt.Sprintf(
					"[equity] %s 的 %d 个控股企业全部被 min_ratio=%.0f 过滤，但最高比例仅 %.4f——该数据源比例字段疑似小数格式，请核实或将 equity_min_ratio 设为 0",
					parent.name, filtered, minRatio, maxSeenRatio)
				// 走 gologger 保证不论本次是否产出资产都可见——
				// errs 仅在最终零资产时才返回(见 Search 末尾)，而主公司通常已产出
				// enterprise_info 等资产，若只靠 errs 这条格式警告会被静默吞掉。
				gologger.Warning().Msg(msg)
				errs = append(errs, msg)
			}
		}
		frontier = next
		if len(frontier) == 0 {
			break
		}
	}
	return errs
}

func (s *CompanySource) genericAsset(company, pid, field string, item gjson.Result) *models.Asset {
	name := firstString(item, "name", "title", "softwareName", "fullname", "simplename", "jobTitle")
	if name == "" {
		name = field
	}
	return s.baseResultAsset(company, pid, field, item).
		WithTitle("[" + field + "] " + name).
		WithTags(field)
}

func (s *CompanySource) baseResultAsset(company, pid, field string, item gjson.Result) *models.Asset {
	asset := models.NewAsset().
		WithSource(s.Name()).
		WithTags("enscan", s.kind).
		WithRaw("company", company).
		WithRaw("pid", pid).
		WithRaw("field", field).
		WithRaw("source_type", s.kind).
		WithRaw("raw_json", item.Raw)
	return asset
}

func (s *CompanySource) fields(cfg *ghostsource.SearchConfig) []string {
	fields := s.configStringSlice("fields", "field")
	if len(fields) == 0 {
		fields = []string{"enterprise_info", "icp", "app", "wechat", "weibo", "copyright", "bidding", "stockchart"}
	}
	if len(cfg.EnableTypes) > 0 {
		fields = intersect(fields, cfg.EnableTypes)
	}
	if len(cfg.DisableTypes) > 0 {
		fields = subtract(fields, cfg.DisableTypes)
	}
	return uniqueStrings(fields)
}

func (s *CompanySource) configString(key, def string) string {
	if v, ok := s.Config()[key].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func (s *CompanySource) configInt(key string, def int) int {
	switch v := s.Config()[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func (s *CompanySource) configBool(key string) bool {
	switch v := s.Config()[key].(type) {
	case bool:
		return v
	case string:
		v = strings.ToLower(strings.TrimSpace(v))
		return v == "1" || v == "true" || v == "yes" || v == "on"
	}
	return false
}

// configBoolDefault 同 configBool，但键缺失时返回 def（用于默认开启的开关）。
func (s *CompanySource) configBoolDefault(key string, def bool) bool {
	if _, ok := s.Config()[key]; !ok {
		return def
	}
	return s.configBool(key)
}

// configFloat 读取浮点配置（支持 int/float64/string）；缺失或非法返回 def。
func (s *CompanySource) configFloat(key string, def float64) float64 {
	switch v := s.Config()[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f
		}
	}
	return def
}

func (s *CompanySource) configStringSlice(keys ...string) []string {
	for _, key := range keys {
		switch v := s.Config()[key].(type) {
		case []string:
			return uniqueStrings(v)
		case []any:
			out := make([]string, 0, len(v))
			for _, item := range v {
				if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
					out = append(out, strings.TrimSpace(str))
				}
			}
			if len(out) > 0 {
				return uniqueStrings(out)
			}
		case string:
			parts := splitList(v)
			if len(parts) > 0 {
				return uniqueStrings(parts)
			}
		}
	}
	return nil
}

func stringValue(cfg map[string]any, keys ...string) string {
	if cfg == nil {
		return ""
	}
	for _, key := range keys {
		if v, ok := cfg[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstString(item gjson.Result, keys ...string) string {
	for _, key := range keys {
		v := strings.TrimSpace(item.Get(key).String())
		if v != "" {
			return v
		}
	}
	return ""
}

func firstSupplier(item gjson.Result, keys ...string) string {
	for _, key := range keys {
		v := item.Get(key)
		if !v.Exists() {
			continue
		}
		if v.IsArray() {
			names := make([]string, 0, len(v.Array()))
			for _, entry := range v.Array() {
				name := firstString(entry, "name", "companyName", "entName", "supplier", "winnerName")
				if name == "" {
					name = strings.TrimSpace(entry.String())
				}
				if name != "" {
					names = append(names, name)
				}
			}
			if len(names) > 0 {
				return strings.Join(uniqueStrings(names), ",")
			}
			continue
		}
		if v.IsObject() {
			name := firstString(v, "name", "companyName", "entName", "supplier", "winnerName")
			if name != "" {
				return name
			}
		}
		value := strings.TrimSpace(v.String())
		if value != "" {
			return value
		}
	}
	return ""
}

func isSoftwareSystemBidding(item gjson.Result) bool {
	return len(matchedSoftwareSystemKeywords(item)) > 0
}

func matchedSoftwareSystemKeywords(item gjson.Result) []string {
	keywords := []string{
		"软件", "系统", "信息化", "数字化", "平台", "开发", "运维", "维护", "升级", "技术服务",
		"管理系统", "业务系统", "应用系统", "系统集成", "数据", "数据库", "大数据", "云平台", "云服务",
		"网络", "网络安全", "安全服务", "服务器", "存储", "机房", "APP", "app", "小程序", "网站",
		"门户", "接口", "API", "api", "IT", "it", "SaaS", "saas", "PaaS", "paas", "ERP", "erp",
		"CRM", "crm", "OA", "oa", "MES", "mes", "WMS", "wms", "智能化",
	}
	text := strings.ToLower(strings.Join([]string{
		firstString(item, "title", "projectName", "noticeTitle", "name"),
		firstString(item, "tender", "purchaser", "buyer", "tenderer", "purchaseUnit"),
		firstSupplier(item, "winner", "winnerName", "winningCompany", "bidWinner", "supplier", "supplierName", "bidderName"),
		firstString(item, "content", "summary", "description", "desc"),
	}, " "))
	matched := make([]string, 0, 4)
	seen := map[string]struct{}{}
	for _, keyword := range keywords {
		if strings.Contains(text, strings.ToLower(keyword)) {
			if _, ok := seen[keyword]; ok {
				continue
			}
			seen[keyword] = struct{}{}
			matched = append(matched, keyword)
		}
	}
	return matched
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func addAsset(assets *[]*models.Asset, seen map[string]struct{}, asset *models.Asset, max int) {
	if asset == nil || len(*assets) >= max {
		return
	}
	key := asset.Key()
	if key == "" {
		if asset.Raw["field"] == "bidding" {
			key = asset.Source + ":bidding:" + asset.Raw["supplier"] + ":" + asset.Raw["bidding_title"]
		} else {
			key = asset.Source + ":" + asset.Title + ":" + asset.Raw["field"] + ":" + asset.Raw["raw_json"]
		}
	}
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}
	*assets = append(*assets, asset)
}

func extractHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, ",") {
		raw = strings.Split(raw, ",")[0]
	}
	if strings.Contains(raw, " ") {
		raw = strings.Fields(raw)[0]
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
}

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, ",") {
		raw = strings.Split(raw, ",")[0]
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return "http://" + raw
}

func splitList(raw string) []string {
	raw = strings.ReplaceAll(raw, "，", ",")
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func intersect(left, right []string) []string {
	allowed := make(map[string]struct{}, len(right))
	for _, value := range right {
		allowed[value] = struct{}{}
	}
	out := make([]string, 0, len(left))
	for _, value := range left {
		if _, ok := allowed[value]; ok {
			out = append(out, value)
		}
	}
	return out
}

func subtract(left, right []string) []string {
	blocked := make(map[string]struct{}, len(right))
	for _, value := range right {
		blocked[value] = struct{}{}
	}
	out := make([]string, 0, len(left))
	for _, value := range left {
		if _, ok := blocked[value]; !ok {
			out = append(out, value)
		}
	}
	return out
}
