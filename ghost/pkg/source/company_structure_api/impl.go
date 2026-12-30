package company_structure_api

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

type CompanyStructureAPI struct {
	*source.BaseSource
	client *req.Client
}

func NewCompanyStructureAPI() *CompanyStructureAPI {
	s := &CompanyStructureAPI{BaseSource: source.NewBaseSource("company_structure_api")}
	s.buildClient()
	return s
}

func (s *CompanyStructureAPI) Name() string      { return s.BaseSource.Name() }
func (s *CompanyStructureAPI) Accepts() []string { return []string{"company", "keyword"} }
func (s *CompanyStructureAPI) NeedsKey() bool    { return false }
func (s *CompanyStructureAPI) SetConfig(cfg map[string]any) error {
	_ = s.BaseSource.SetConfig(cfg)
	s.buildClient()
	return nil
}

func (s *CompanyStructureAPI) buildClient() {
	timeout := 60 * time.Second
	if v, ok := s.Config()["timeout"].(int); ok && v > 0 {
		timeout = time.Duration(v) * time.Second
	}
	s.client = source.NewClient().SetTimeout(timeout).SetUserAgent("Ghost-Go/1.0")
}

func (s *CompanyStructureAPI) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{MaxAssets: 500}
	for _, opt := range opts {
		opt(cfg)
	}
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = 500
	}
	if s.client == nil {
		s.buildClient()
	}
	endpoint := configString(s.Config(), "enscan_endpoint", "endpoint")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8080/api"
	}
	payload := map[string]any{"keyword": target, "type": configStringDefault(s.Config(), "type", "aqc,tyc"), "field": configString(s.Config(), "field", "fields"), "invest": configBool(s.Config(), "invest")}
	resp, err := s.client.R().SetContext(ctx).SetHeader("Content-Type", "application/json").SetBodyJsonMarshal(payload).Post(endpoint)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("company_structure_api status %d", resp.StatusCode)
	}
	if !gjson.Valid(resp.String()) {
		return nil, fmt.Errorf("invalid json from company_structure_api")
	}
	data := gjson.Parse(resp.String())
	assets := s.parseResponse(target, data)
	if len(assets) > cfg.MaxAssets {
		assets = assets[:cfg.MaxAssets]
	}
	return assets, nil
}

func (s *CompanyStructureAPI) parseResponse(target string, data gjson.Result) []*models.Asset {
	var assets []*models.Asset
	for _, key := range []string{"enterprise_info", "enterprise", "companies", "data.enterprise_info"} {
		for _, item := range data.Get(key).Array() {
			assets = append(assets, s.companyAsset(target, item))
		}
	}
	for _, key := range []string{"icp_info", "icp", "data.icp_info"} {
		for _, item := range data.Get(key).Array() {
			assets = append(assets, s.icpAsset(item))
		}
	}
	for _, key := range []string{"app_info", "app", "data.app_info"} {
		for _, item := range data.Get(key).Array() {
			assets = append(assets, s.namedAsset("[APP] ", "app", item))
		}
	}
	for _, key := range []string{"wechat_info", "wechat", "data.wechat_info"} {
		for _, item := range data.Get(key).Array() {
			assets = append(assets, s.namedAsset("[Wechat] ", "wechat", item))
		}
	}
	// 控股 / 投资 / 分支关系：MCP 后端在 field 含 holds/invest/branch 或 invest=true 时返回。
	// 之前只解析 enterprise/icp/app/wechat，这些关系数据即使被请求也会被静默丢弃。
	// 打上 holds/invest/branch 标签并写 related_company/related_pid/hold_ratio，
	// 使其被 isEquityRelation 识别，接入与原生穿透一致的合并/控股表/CSV/XLSX 出口。
	for _, field := range []string{"holds", "invest", "branch"} {
		for _, key := range []string{field + "_info", field, "data." + field + "_info", "data." + field} {
			arr := data.Get(key).Array()
			if len(arr) == 0 {
				continue
			}
			for _, item := range arr {
				assets = append(assets, s.relationAsset(field, item))
			}
			break // 命中一个键别名即止，避免同段数据被多别名重复计入
		}
	}
	if len(assets) == 0 && data.Get("data").Exists() {
		for _, item := range data.Get("data").Array() {
			assets = append(assets, s.companyAsset(target, item))
		}
	}
	return assets
}

// relationAsset 构造控股/投资/分支关系资产，字段候选与原生 companyRelationAsset 对齐
// （aqc: entName/proportion/pid；tyc: name/percent/cid）。
func (s *CompanyStructureAPI) relationAsset(field string, item gjson.Result) *models.Asset {
	name := firstJSON(item, "entName", "name", "company", "companyName")
	asset := models.NewAsset().
		WithTitle("["+field+"] "+name).
		WithSource(s.Name()).
		WithTags("company", field, "enscan_mcp").
		WithRaw("field", field).
		WithRaw("raw_json", item.Raw)
	if name != "" {
		asset.WithRaw("related_company", name)
	}
	if pid := firstJSON(item, "pid", "id", "cid", "gid"); pid != "" {
		asset.WithRaw("related_pid", pid)
	}
	if ratio := firstJSON(item, "proportion", "percent", "regRate", "investRate", "holdRate", "ratio"); ratio != "" {
		asset.WithRaw("hold_ratio", normalizeMCPRatio(ratio))
	}
	if level := firstJSON(item, "holdLevel", "level", "shareLevel"); level != "" {
		asset.WithRaw("hold_level", level)
	}
	return asset
}

func (s *CompanyStructureAPI) companyAsset(target string, item gjson.Result) *models.Asset {
	name := firstJSON(item, "name", "entName", "company", "companyName")
	if name == "" {
		name = target
	}
	asset := models.NewAsset().WithTitle("[Company] "+name).WithSource(s.Name()).WithTags("company", "enscan_mcp").WithRaw("company", name)
	if pid := firstJSON(item, "pid", "id", "gid"); pid != "" {
		asset.WithRaw("pid", pid)
	}
	if status := firstJSON(item, "status", "openStatus", "regStatus"); status != "" {
		asset.WithRaw("status", status)
	}
	if website := firstJSON(item, "website", "webSite", "homeSite", "domain"); website != "" {
		asset.WithURL(normalizeMCPURL(website)).WithHost(strings.TrimPrefix(strings.TrimPrefix(website, "http://"), "https://"))
	}
	return asset
}

func (s *CompanyStructureAPI) icpAsset(item gjson.Result) *models.Asset {
	domain := firstJSON(item, "domain", "homeSite", "website", "webSite")
	icp := firstJSON(item, "icp", "icpNo", "liscense", "icpNum")
	asset := models.NewAsset().WithTitle("[ICP] "+firstNonEmptyString(domain, icp)).WithSource(s.Name()).WithTags("icp", "enscan_mcp").WithICP(icp)
	if domain != "" {
		asset.WithHost(strings.TrimPrefix(strings.TrimPrefix(domain, "http://"), "https://")).WithDomain(strings.TrimPrefix(strings.TrimPrefix(domain, "http://"), "https://")).WithURL(normalizeMCPURL(domain))
	}
	return asset
}

func (s *CompanyStructureAPI) namedAsset(prefix, tag string, item gjson.Result) *models.Asset {
	name := firstJSON(item, "name", "title", "appName", "wechatName")
	asset := models.NewAsset().WithTitle(prefix+name).WithSource(s.Name()).WithTags(tag, "enscan_mcp").WithRaw("raw_json", item.Raw)
	return asset
}

func configString(cfg map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := cfg[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
func configStringDefault(cfg map[string]any, key, def string) string {
	if v := configString(cfg, key); v != "" {
		return v
	}
	return def
}
func configBool(cfg map[string]any, key string) bool {
	if v, ok := cfg[key].(bool); ok {
		return v
	}
	if v, ok := cfg[key].(string); ok {
		v = strings.ToLower(strings.TrimSpace(v))
		return v == "true" || v == "1" || v == "yes"
	}
	return false
}
func firstJSON(item gjson.Result, keys ...string) string {
	for _, key := range keys {
		if v := strings.TrimSpace(item.Get(key).String()); v != "" {
			return v
		}
	}
	return ""
}
func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
func normalizeMCPURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return "http://" + raw
}

// normalizeMCPRatio 与原生 normalizeRatio 同语义：纯数字（含小数）补百分号，
// 已带 % 或非数字文本（如"实际控制"）原样保留。保证控股比例在统一控股表中格式一致。
func normalizeMCPRatio(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasSuffix(raw, "%") {
		return raw
	}
	if _, err := strconv.ParseFloat(raw, 64); err == nil {
		return raw + "%"
	}
	return raw
}
