// Package zerozone_extra 零零信安 0.zone 扩展数据类型（被动）。
// 主引擎只查 site，本插件查询其他 9 种数据类型：
// domain, app, apk, email, code, org, member, branch, darknet。
package zerozone_extra

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const apiURL = "https://0.zone/api/data/"

// 显示用的中文名（也用作 Asset.tags）
var typeLabels = map[string]string{
	"domain":    "域名",
	"app":       "移动应用",
	"apk":       "APK",
	"email":     "邮箱",
	"code":      "代码泄露",
	"org":       "公司组织",
	"member":    "公司成员",
	"branch":    "分支机构",
	"darknet":   "暗网情报",
	"supply":    "供应链",
	"telegram":  "Telegram",
	"sensitive": "敏感信息",
}

// defaultTypes 默认查询类型（排除付费 darknet 和需精确公司名的 branch）
var defaultTypes = []string{"domain", "code"}

// ZeroZoneExtra 数据源
type ZeroZoneExtra struct {
	*source.BaseSource
	client        *req.Client
	types         []string
	endpoint      string
	importantOnly bool
	fixedType     string
	budgetDir     string
}

func NewFor(name, kind string) *ZeroZoneExtra {
	z := New()
	z.BaseSource = source.NewBaseSource(name)
	z.types = []string{kind}
	z.fixedType = kind
	return z
}

// New 创建 ZeroZoneExtra 数据源
func New() *ZeroZoneExtra {
	return &ZeroZoneExtra{
		BaseSource:    source.NewBaseSource("zerozone_extra"),
		client:        source.NewClient().SetTimeout(25 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; PassiveRecon/1.0)"),
		types:         defaultTypes,
		endpoint:      apiURL,
		importantOnly: true,
		budgetDir:     "data/zerozone_budget",
	}
}

// Accepts 接受的输入类型
func (z *ZeroZoneExtra) Accepts() []string {
	return []string{"domain", "company", "ip", "keyword"}
}

// NeedsKey 是否需要 API Key
func (z *ZeroZoneExtra) NeedsKey() bool { return true }

// SetConfig 设置配置
func (z *ZeroZoneExtra) SetConfig(cfg map[string]any) error {
	_ = z.BaseSource.SetConfig(cfg)
	if value, ok := cfg["budget_dir"].(string); ok && value != "" {
		z.budgetDir = value
	}
	if v, ok := cfg["code_important_only"].(bool); ok {
		z.importantOnly = v
	}
	if v, ok := cfg["proxy"].(string); ok && v != "" {
		z.client.SetProxyURL(v)
	}
	if v, ok := cfg["timeout"].(int); ok && v > 0 {
		z.client.SetTimeout(time.Duration(v) * time.Second)
	}
	if z.fixedType != "" {
		z.types = []string{z.fixedType}
		return nil
	}
	if v, ok := cfg["types"].([]string); ok && len(v) > 0 {
		z.types = v
	} else if v, ok := cfg["types"].([]any); ok {
		var ts []string
		for _, t := range v {
			if s, ok := t.(string); ok {
				ts = append(ts, s)
			}
		}
		if len(ts) > 0 {
			z.types = ts
		}
	}
	return nil
}

// Search 执行搜索
func (z *ZeroZoneExtra) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if z.Key() == "" || target == "" {
		return nil, fmt.Errorf("zerozone_extra needs key and target")
	}
	maxPerType := cfg.MaxAssets

	var all []*models.Asset
	var failures []error
	for _, qt := range z.types {
		if _, ok := typeLabels[qt]; !ok {
			continue
		}
		assets, err := z.searchType(ctx, target, qt, maxPerType)
		all = append(all, assets...)
		if err != nil {
			failures = append(failures, fmt.Errorf("0.zone %s: %w", qt, err))
			continue
		}
	}
	return all, errors.Join(failures...)
}

// searchType 单一类型查询，自动分页
func (z *ZeroZoneExtra) searchType(ctx context.Context, query, qt string, maxTotal int) ([]*models.Asset, error) {
	const pagesize = 100
	var out []*models.Asset
	seen := map[string]bool{}
	var cursor any
	seenCursors := map[string]bool{}
	pageDigests := map[string]bool{}
	received := int64(0)
	for page := 1; ; page++ {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		expression := query
		if !strings.ContainsAny(query, "=:&|") {
			if qt == "domain" {
				expression = "domain==" + query
			}
			if qt == "code" {
				expression = "keyword==" + query
			}
		}
		body := map[string]any{
			"query":       expression,
			"query_type":  qt,
			"page":        page,
			"pagesize":    pagesize,
			"zone_key_id": z.Key(),
			"zb_pay":      0,
		}
		if cursor != nil {
			delete(body, "page")
			body["next"] = cursor
		}
		var finish func(string) error
		if z.endpoint == apiURL {
			var err error
			finish, err = reserveModuleBudget(ctx, z.budgetDir, z.Key(), qt, time.Now())
			if err != nil {
				return out, err
			}
		}
		resp, err := z.client.R().
			SetContext(ctx).
			SetHeader("Content-Type", "application/json").
			SetBodyJsonMarshal(body).
			Post(z.endpoint)
		if finish != nil {
			body := ""
			if resp != nil {
				body = resp.String()
			}
			if budgetErr := finish(body); budgetErr != nil {
				return out, fmt.Errorf("cannot commit API budget after provider response")
			}
		}
		if err != nil {
			return out, fmt.Errorf("provider request failed: %s", strings.ReplaceAll(err.Error(), z.Key(), "[redacted]"))
		}
		if resp.StatusCode != 200 {
			return out, fmt.Errorf("0.zone status %d", resp.StatusCode)
		}
		raw := resp.String()
		if !gjson.Valid(raw) {
			return out, fmt.Errorf("provider returned invalid JSON")
		}
		code := gjson.Get(raw, "code").String()
		if code != "0" && code != "200" {
			return out, fmt.Errorf("0.zone code=%s msg=%s", code, strings.ReplaceAll(gjson.Get(raw, "message").String(), z.Key(), "[redacted]"))
		}
		data := gjson.Get(raw, "data")
		if !data.IsArray() {
			for _, field := range []string{"list", "items", "data", "data_list"} {
				if value := data.Get(field); value.IsArray() {
					data = value
					break
				}
			}
		}
		if !data.IsArray() {
			return out, fmt.Errorf("provider response missing result list")
		}
		items := data.Array()
		received += int64(len(items))
		if len(items) == 0 {
			break
		}
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(data.Raw)))
		if pageDigests[digest] {
			return out, fmt.Errorf("provider result page repeated")
		}
		pageDigests[digest] = true
		for _, it := range items {
			asset := rowToAsset(it, qt)
			if qt == "code" {
				content, findings := scopedImportantCode(it, query)
				if z.importantOnly && len(findings) == 0 {
					continue
				}
				encoded, _ := json.Marshal(findings)
				asset.WithRaw("code_important", strconv.FormatBool(len(findings) > 0)).WithRaw("code_findings", string(encoded)).WithRaw("code_content", content).WithRaw("query_target", query)
			}
			asset.WithRaw("provider_id", strOr(it, "_id", "id"))
			identity := asset.Key()
			if seen[identity] {
				continue
			}
			seen[identity] = true
			out = append(out, asset)
			if maxTotal > 0 && len(out) >= maxTotal {
				return out, nil
			}
		}
		next := gjson.Get(raw, "next")
		if !next.Exists() {
			next = gjson.Get(raw, "data.next")
		}
		total := gjson.Get(raw, "total")
		if !total.Exists() {
			total = gjson.Get(raw, "data.total")
		}
		hasCursor := next.Exists() && next.Type != gjson.Null && next.String() != "" && next.String() != "0" && next.String() != "-1"
		if hasCursor {
			if seenCursors[next.Raw] {
				return out, fmt.Errorf("provider pagination cursor repeated")
			}
			seenCursors[next.Raw] = true
			cursor = next.Value()
		} else {
			wasCursor := cursor != nil
			cursor = nil
			if total.Exists() && total.Type != gjson.Null {
				if received >= total.Int() {
					break
				}
				if wasCursor {
					return out, fmt.Errorf("provider cursor ended before total; collected results preserved")
				}
			} else if len(items) < pagesize || wasCursor || next.Exists() && qt != "domain" {
				break
			}
		}
		usage := strings.Split(gjson.Get(raw, "today_api_search_count."+qt).String(), "/")
		if len(usage) == 2 {
			used, _ := strconv.Atoi(usage[0])
			limit, _ := strconv.Atoi(usage[1])
			if limit > 0 && used >= limit {
				return out, fmt.Errorf("daily %s API quota exhausted; partial results preserved", qt)
			}
		}
	}
	return out, nil
}

// rowToAsset 把单行 JSON 转 Asset
func rowToAsset(row gjson.Result, qt string) *models.Asset {
	label := typeLabels[qt]
	tags := []string{"0zone-" + qt, "0zone:" + label}

	company := flatStr(row.Get("company"))
	if company == "" {
		company = flatStr(row.Get("group"))
	}

	a := models.NewAsset().WithSource("zerozone-" + qt).WithTags(tags...)

	switch qt {
	case "domain":
		a.WithDomain(strOr(row, "domain", "root_domain")).
			WithHost(row.Get("domain").String()).
			WithIP(row.Get("msg.ip").String()).
			WithURL(row.Get("url").String()).
			WithICP(row.Get("icp").String()).
			WithOrg(company).
			WithUpdateTime(row.Get("timestamp").String())

	case "app", "apk":
		appURL := row.Get("msg.app_url").String()
		if appURL == "" {
			appURL = row.Get("msg.download_url").String()
		}
		a.WithTitle(truncate(row.Get("title").String(), 200)).
			WithURL(appURL).
			WithOrg(company).
			WithService(qt).
			WithICP(row.Get("icp").String()).
			WithUpdateTime(strOr(row, "timestamp_update", "timestamp"))
		if t := row.Get("type").String(); t != "" {
			a.WithTags(t)
		}

	case "email":
		em := flatStr(row.Get("email"))
		emType := flatStr(row.Get("email_type"))
		mailDomain := flatStr(row.Get("mail_domain"))
		leak := row.Get("leakage_num").Int()
		a.WithHost(em).
			WithDomain(mailDomain).
			WithOrg(company).
			WithTitle(strings.TrimRight(fmt.Sprintf("%s | 泄露 %d 次", emType, leak), " |")).
			WithUpdateTime(strOr(row, "leakage_update_time", "timestamp"))
		if leak > 0 {
			a.WithTags("有泄露")
		}

	case "code":
		repoStr := row.Get("repository.full_name").String()
		if repoStr == "" {
			repoStr = row.Get("repository.name").String()
		}
		if repoStr == "" {
			repoStr = flatStr(row.Get("repository"))
		}
		ownerStr := row.Get("owner.login").String()
		if ownerStr == "" {
			ownerStr = row.Get("owner.name").String()
		}
		if ownerStr == "" {
			ownerStr = flatStr(row.Get("owner"))
		}
		a.WithURL(row.Get("url").String()).
			WithTitle(truncate(row.Get("name").String(), 200)).
			WithHost(repoStr).
			WithOrg(ownerStr).
			WithUpdateTime(row.Get("timestamp").String())
		if src := row.Get("source").String(); src != "" {
			a.WithTags(src)
		}
		for _, t := range row.Get("tags").Array() {
			if s := t.String(); s != "" {
				a.WithTags(s)
			}
		}

	case "org":
		name := strOr(row, "company", "name_cn", "name_en")
		a.WithOrg(name).
			WithTitle(strOr(row, "name_cn", "name_en")).
			WithUpdateTime(strOr(row, "timestamp_update", "timestamp"))
		if p := row.Get("parent_company").String(); p != "" {
			a.WithTags(p)
		}
		for _, r := range row.Get("regions").Array() {
			if s := r.String(); s != "" {
				a.WithTags(s)
			}
		}

	case "member":
		positions := row.Get("msg.position").Array()
		var pos []string
		for _, p := range positions {
			pos = append(pos, p.String())
		}
		a.WithHost(row.Get("name").String()).
			WithOrg(company).
			WithTitle(strings.Join(pos, ", ")).
			WithUpdateTime(row.Get("timestamp").String())

	case "branch":
		a.WithOrg(strOr(row, "company", "name")).
			WithTitle(strOr(row, "address", "location")).
			WithUpdateTime(row.Get("timestamp").String())

	default:
		a.WithTitle(truncate(strOr(row, "title", "name"), 200)).
			WithURL(row.Get("url").String())
	}
	a.Normalize()
	return a
}

// flatStr 把任意值（含 list/dict）安全压成字符串
func flatStr(v gjson.Result) string {
	if !v.Exists() {
		return ""
	}
	switch {
	case v.IsArray():
		var parts []string
		for _, x := range v.Array() {
			if s := flatStr(x); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	case v.IsObject():
		for _, k := range []string{"name", "value", "title", "login", "full_name", "id"} {
			if g := v.Get(k); g.Exists() {
				return flatStr(g)
			}
		}
		return ""
	default:
		return v.String()
	}
}

// strOr 返回第一个非空字段
func strOr(row gjson.Result, keys ...string) string {
	for _, k := range keys {
		if s := row.Get(k).String(); s != "" {
			return s
		}
	}
	return ""
}

// truncate 截断字符串（按 rune，避免切坏多字节中文）
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
