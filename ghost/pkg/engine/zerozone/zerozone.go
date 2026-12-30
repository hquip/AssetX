// Package zerozone 零零信安 0.zone 数据源（POST /api/data/）。
//
// 现代 API（2025+）：
//
//	endpoint: https://0.zone/api/data/
//	method:   POST JSON
//	body:     {query, query_type, page, pagesize, zone_key_id}
//	response: {code, message, data:[...], total}
//
// query_type 枚举：site / domain / app / email / code / org / member / branch / darknet（apk 已废弃）
// 默认走 site；若 query 是 `domain:"x"` 单字段，自动改成 query_type=domain（拿子域）。
package zerozone

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/imroc/req/v3"
	"github.com/tidwall/gjson"
)

const (
	defaultZeroZoneURL = "https://0.zone/api/data/"
	defaultSize        = 100
)

// termRE 单字段表达式 field:"value" / field='value' / field=value
var termRE = regexp.MustCompile(`(?i)([A-Za-z][A-Za-z0-9_.\-]*)\s*(?:==|:|=)\s*(?:"([^"]+)"|'([^']+)'|([^\s()&|]+))`)

// ZeroZone 实现 ZeroZone 引擎
type ZeroZone struct {
	*engine.BaseEngine
	client  *req.Client
	baseURL string
}

// NewZeroZone 创建 ZeroZone 引擎
func NewZeroZone() *ZeroZone {
	z := &ZeroZone{
		BaseEngine: engine.NewBaseEngine("zerozone"),
		baseURL:    defaultZeroZoneURL,
	}
	return z
}

// Name 返回引擎名称
func (z *ZeroZone) Name() string {
	return z.BaseEngine.Name()
}

// SetProxy 设置代理
func (z *ZeroZone) SetProxy(proxy string) {
	z.BaseEngine.SetProxy(proxy)
	z.buildClient()
}

// SetTimeout 设置超时
func (z *ZeroZone) SetTimeout(timeout time.Duration) {
	z.BaseEngine.SetTimeout(timeout)
	z.buildClient()
}

// SetKey 设置 API Key
func (z *ZeroZone) SetKey(key string) {
	z.BaseEngine.SetKey(key)
	z.buildClient()
}

// SetKeys 设置多个 API Key
func (z *ZeroZone) SetKeys(keys []string) {
	z.BaseEngine.SetKeys(keys)
	z.buildClient()
}

// buildClient 构建 HTTP 客户端
func (z *ZeroZone) buildClient() {
	c := req.C()
	c.SetTimeout(z.BaseEngine.Timeout())
	if z.BaseEngine.Proxy() != "" {
		c.SetProxyURL(z.BaseEngine.Proxy())
	}
	c.SetUserAgent(z.BaseEngine.UserAgent())
	z.client = c
}

// parseSimpleDSL 把简单 `field:"value"` DSL 转成 (query_type, value)。
// 仅当全文是单个 field 项时生效（与 Python 引擎语义一致）：
//
//	`domain:"qq.com"`            → ("domain", "qq.com")    返回该域的全部子域
//	`host:"sub.qq.com"`          → ("domain", "sub.qq.com") 也按 domain 处理
//	`ip:"1.2.3.4" && port:"443"` → ("site", 整段)         交给原生 site 查询
func parseSimpleDSL(query string) (qtype, qvalue string) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "site", ""
	}
	matches := termRE.FindAllStringSubmatchIndex(q, -1)
	if len(matches) != 1 {
		return "site", q
	}
	// 必须是整段全部由这一个 term 组成（前后不能有 && / || / 括号）
	m := matches[0]
	if m[0] != 0 || m[1] != len(q) {
		return "site", q
	}
	subs := termRE.FindStringSubmatch(q)
	field := strings.ToLower(subs[1])
	val := subs[2]
	if val == "" {
		val = subs[3]
	}
	if val == "" {
		val = subs[4]
	}
	if field == "domain" {
		return "domain", val
	}
	if (field == "host" || field == "hostname") && strings.Contains(val, ".") && net.ParseIP(val) == nil {
		return "domain", val
	}
	return "site", q
}

// Search 执行搜索（POST /api/data/）。
// site 类查询（公司名/关键词）会额外查移动端应用(query_type=app)，
// 拿到 APP/小程序/公众号/iOS，按 type 打 tag 供报告按类型拆 sheet。
func (z *ZeroZone) Search(ctx context.Context, query string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if z.client == nil {
		z.buildClient()
	}
	cfg := &engine.SearchConfig{
		Size:     defaultSize,
		MaxTotal: 0,
		Timeout:  z.BaseEngine.Timeout(),
	}
	for _, opt := range opts {
		opt(cfg)
	}

	qtype, qval := parseSimpleDSL(query)
	queryTypes := []string{qtype}
	if qtype == "site" {
		// 公司/关键词目标额外查移动端应用，覆盖 APP/小程序/公众号/iOS。
		queryTypes = append(queryTypes, "app")
	}

	var allAssets []*models.Asset
	var failures []error
	seen := make(map[string]struct{}, 1024)
	for _, qt := range queryTypes {
		if cfg.MaxTotal > 0 && len(allAssets) >= cfg.MaxTotal {
			break
		}
		remaining := 0
		if cfg.MaxTotal > 0 {
			remaining = cfg.MaxTotal - len(allAssets)
		}
		assets, err := z.fetchType(ctx, qt, qval, cfg, seen, remaining, "")
		allAssets = append(allAssets, assets...)
		if err != nil {
			failures = append(failures, err)
		}
	}
	if cfg.MaxTotal > 0 && len(allAssets) > cfg.MaxTotal {
		allAssets = allAssets[:cfg.MaxTotal]
	}
	return allAssets, errors.Join(failures...)
}

// SearchMobile uses the current official app module and scroll pagination.
// The local result cap counts only the requested asset type, and zero means unlimited.
func (z *ZeroZone) SearchMobile(ctx context.Context, query, kind string, opts ...engine.SearchOption) ([]*models.Asset, error) {
	if kind != "all" && kind != "app" && kind != "miniapp" && kind != "wechat" {
		return nil, fmt.Errorf("invalid mobile asset type")
	}
	if z.client == nil {
		z.buildClient()
	}
	cfg := &engine.SearchConfig{Size: defaultSize, Timeout: z.Timeout()}
	for _, opt := range opts {
		opt(cfg)
	}
	return z.fetchType(ctx, "app", strings.TrimSpace(query), cfg, make(map[string]struct{}), cfg.MaxTotal, kind)
}

// fetchType 拉取单个 query_type 的全部分页（尽力而为：出错返回已采集的，不中断其它类型）。
func (z *ZeroZone) fetchType(ctx context.Context, qtype, qval string, cfg *engine.SearchConfig, seen map[string]struct{}, remain int, kind string) ([]*models.Asset, error) {
	var out []*models.Asset
	page := 1
	pageSize := cfg.Size
	if pageSize <= 0 || pageSize > 100 {
		pageSize = defaultSize
	}
	if z.CurrentKey() == "" {
		return nil, fmt.Errorf("0.zone API key is not configured")
	}
	var cursor any = 0
	useCursor := qtype == "app"
	lastPage := ""
	seenCursors := make(map[string]struct{})
	for remain <= 0 || len(out) < remain {
		body := map[string]any{
			"zb_pay":     0,
			"query":      qval,
			"query_type": qtype,
			"page":       page,
			"pagesize":   pageSize,
		}
		if useCursor {
			delete(body, "page")
			body["next"] = cursor
		}
		// 401/403/429/5xx 自动轮 key + 退避重试；zone_key_id 用当前 key 重填。
		resp, err := engine.DoWithRetry(ctx, z.BaseEngine, engine.RetryConfig{}, func() (*req.Response, error) {
			body["zone_key_id"] = z.BaseEngine.CurrentKey()
			return z.client.R().
				SetContext(ctx).
				SetHeader("Content-Type", "application/json").
				SetBodyJsonMarshal(body).
				Post(z.baseURL)
		})
		if err != nil {
			return out, z.safeError(err.Error())
		}
		if resp == nil || resp.StatusCode != 200 {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			return out, fmt.Errorf("0.zone %s HTTP %d", qtype, status)
		}
		text := resp.String()
		if !gjson.Valid(text) {
			return out, fmt.Errorf("0.zone %s returned invalid JSON", qtype)
		}
		data := gjson.Parse(text)
		code := data.Get("code")
		// 0 / 200 / "0" 都视为成功（Python 兼容）
		if code.Type != gjson.Null && code.String() != "0" && code.String() != "200" {
			// 额度/积分耗尽：标记当前 key 耗尽，切下一个未耗尽 key，同页续拉（不丢已采）。
			msg := firstZE(data, "message", "msg", "error")
			if engine.IsQuotaError(msg) || engine.IsQuotaError(code.String()) {
				z.BaseEngine.MarkCurrentKeyExhausted()
				if z.BaseEngine.SwitchToNextUsableKey() {
					if serr := engine.SleepCtx(ctx, 500*time.Millisecond); serr != nil {
						return out, serr
					}
					continue
				}
			}
			return out, z.safeError(fmt.Sprintf("0.zone %s: code=%s %s", qtype, code.String(), msg))
		}
		// data 可能是 list，也可能是 {list:[...]} / {data:[...]} / {items:[...]}
		var items []gjson.Result
		raw := data.Get("data")
		if raw.IsArray() {
			items = raw.Array()
		} else if raw.IsObject() {
			for _, k := range []string{"list", "data", "items", "data_list"} {
				if sub := raw.Get(k); sub.IsArray() {
					items = sub.Array()
					break
				}
			}
		}
		if len(items) == 0 {
			if raw.IsArray() || raw.IsObject() {
				return out, nil
			}
			return out, fmt.Errorf("0.zone %s response is missing data", qtype)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(raw.Raw)))
		if digest == lastPage {
			return out, fmt.Errorf("0.zone pagination did not advance; collected results preserved")
		}
		lastPage = digest
		for _, it := range items {
			a := rowToAsset(it, qtype)
			if a == nil {
				continue
			}
			if kind != "" && kind != "all" && a.MobileAssetType() != kind {
				continue
			}
			k := zeDedupKey(a)
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, a)
			if remain > 0 && len(out) >= remain {
				break
			}
		}
		if remain > 0 && len(out) >= remain {
			return out, nil
		}
		next := data.Get("next")
		if !next.Exists() {
			next = data.Get("data.next")
		}
		if useCursor && next.Exists() {
			if next.Type == gjson.Null || next.String() == "" || next.String() == "0" || next.String() == "-1" {
				return out, nil
			}
			if fmt.Sprint(cursor) == next.String() {
				return out, fmt.Errorf("0.zone scroll cursor did not advance; collected results preserved")
			}
			if _, exists := seenCursors[next.String()]; exists {
				return out, fmt.Errorf("0.zone scroll cursor repeated; collected results preserved")
			}
			seenCursors[next.String()] = struct{}{}
			cursor = next.Value()
		} else {
			// Older/custom providers may return page-based responses even for app.
			useCursor = false
			if len(items) < pageSize {
				return out, nil
			}
		}
		page++
		if err := engine.SleepCtx(ctx, 600*time.Millisecond); err != nil { // 0.zone QPS 限速
			return out, err
		}
	}
	return out, nil
}

func (z *ZeroZone) safeError(message string) error {
	for _, key := range z.Keys() {
		if key != "" {
			message = strings.ReplaceAll(message, key, "[redacted]")
		}
	}
	message = strings.ReplaceAll(message, "\x00", "")
	if len(message) > 1000 {
		message = message[:1000]
	}
	return errors.New(message)
}

// zeDedupKey 去重键：网络资产用 ip|port|host|domain|url；移动应用使用类型和稳定 ID。
func zeDedupKey(a *models.Asset) string {
	if key := a.MobileIdentity(); key != "" {
		return key
	}
	if a.IP == "" && a.Host == "" && a.Domain == "" && a.URL == "" {
		return "app|" + a.Title
	}
	return a.IP + "|" + fmt.Sprintf("%d", a.Port) + "|" + a.Host + "|" + a.Domain + "|" + a.URL
}

// firstZE 取 it 中第一个非空字段。
func firstZE(it gjson.Result, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(it.Get(k).String()); v != "" {
			return v
		}
	}
	return ""
}

// rowToAsset 把一行 JSON 转 Asset。site/domain 走不同字段映射。
func rowToAsset(it gjson.Result, qtype string) *models.Asset {
	if !it.IsObject() {
		return nil
	}

	// company 可能是 list 或 string
	orgStr := ""
	if c := it.Get("company"); c.IsArray() && len(c.Array()) > 0 {
		orgStr = c.Array()[0].String()
	} else if c.Type == gjson.String {
		orgStr = c.String()
	} else if g := it.Get("group"); g.Type == gjson.String {
		orgStr = g.String()
	}

	// 移动端应用(apk/app)：基础字段在顶层(title/type/group)，详情多在 msg 子对象。
	// type：微信公众号/微信小程序/iOS/安卓APK；
	// msg：wechat_id/appid/original_id/page_path/app_url/iconUrl/code（小程序逆向/APK 下载关键）。
	if qtype == "apk" || qtype == "app" {
		return rowToMobile(it, orgStr)
	}

	if qtype == "domain" {
		// domain 查询返回的行是 {domain, root_domain, icp, company, msg:{ip,...}}
		domain := it.Get("domain").String()
		host := domain
		ip := it.Get("msg.ip").String()
		if ip == "" {
			ip = it.Get("ip").String()
		}
		a := models.NewAsset().
			WithDomain(it.Get("root_domain").String()).
			WithHost(host).
			WithIP(ip).
			WithSource("zerozone").
			WithTags("engine", "zerozone", "zerozone-domain")
		if icp := it.Get("beian").String(); icp != "" {
			a = a.WithICP(icp)
		} else if icp := it.Get("icp").String(); icp != "" {
			a = a.WithICP(icp)
		}
		if orgStr != "" {
			a = a.WithOrg(orgStr)
		}
		if company := it.Get("company"); company.Type == gjson.String {
			encoded, _ := json.Marshal([]string{company.String()})
			a.WithRaw("provider_companies", string(encoded))
		} else if company.IsArray() {
			a.WithRaw("provider_companies", company.Raw)
		}
		return a
	}

	// site 查询：标准 IP:port 资产
	ip := it.Get("ip").String()
	if ip == "" {
		ip = it.Get("ip_addr").String()
	}
	port := int(it.Get("port").Int())
	hostname := it.Get("hostname").String()
	if hostname == "" {
		hostname = it.Get("ssl_hostname").String()
	}
	domain := it.Get("toplv_domain").String()
	if domain == "" {
		domain = hostname
	}
	server := it.Get("server_name").String()
	if server == "" {
		server = it.Get("server_brand").String()
	}
	svc := it.Get("service").String()
	if svc == "" {
		svc = it.Get("app_name").String()
	}
	osName := it.Get("os_name").String()
	if osName == "" {
		osName = it.Get("os").String()
	}
	icp := it.Get("beian").String()
	if icp == "" {
		icp = it.Get("icp").String()
	}
	asnOrg := it.Get("asn_org").String()
	if asnOrg == "" {
		asnOrg = orgStr
	}

	a := models.NewAsset().
		WithIP(ip).
		WithPort(port).
		WithProtocol(it.Get("protocol").String()).
		WithDomain(domain).
		WithHost(hostname).
		WithURL(it.Get("url").String()).
		WithTitle(it.Get("title").String()).
		WithServer(server).
		WithService(svc).
		WithOS(osName).
		WithCountry(it.Get("country").String()).
		WithProvince(it.Get("province").String()).
		WithCity(it.Get("city").String()).
		WithASN(it.Get("asn").String()).
		WithOrg(asnOrg).
		WithSource("zerozone").
		WithTags("engine", "zerozone")
	if icp != "" {
		a = a.WithICP(icp)
	}
	if cms := it.Get("cms").String(); cms != "" && cms != "unknown" {
		a = a.WithProduct(cms)
	}
	if ts := it.Get("timestamp").String(); ts != "" {
		a = a.WithUpdateTime(ts)
	}
	return a
}
