// Package assetx converts Ghost collection results into AssetX ingest models.
// It performs no network requests.
package assetx

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
)

// X(AssetX) ingest 各字段的 zod 上限——取平台端两处校验中更严者：lib/ingest.ts 的
// AssetIn（如 url≤4096）与 routes/ingest.ts superRefine 的 ASSET_FIELD_LIMITS（如
// host≤1024）。出站前把字段截断到这些上限，避免单条越界导致 X 端整批 zod 校验失败
// 返回 400（一批 5000 条里只要一条超长，整批被拒、重试也全灭）。截掉的都是超长噪声，
// 不损失情报。数组上限对齐 tags≤64 / frameworks≤128。
const (
	maxHostLen     = 1024 // AssetIn 2048、superRefine 1024 → 取严
	maxDomainLen   = 253
	maxIPLen       = 64
	maxProtocolLen = 32
	maxURLLen      = 4096 // AssetIn 4096、superRefine 8192 → 取严
	maxTitleLen    = 2048
	maxServerLen   = 1024
	maxOrgLen      = 1024
	maxGeoLen      = 128 // country / province / city 同为 128
	maxASNLen      = 64
	maxICPLen      = 256
	maxScopeLen    = 253
	maxTags        = 64  // tags 数组元素数上限
	maxFrameworks  = 128 // frameworks 数组元素数上限
)

// clampField 按 UTF-16 code unit 数把字符串截断到 max，与 X 端 zod .max() 的计数口径
// 一致（JS string.length 按 UTF-16 计：BMP 字符占 1、增补平面字符如 emoji 占 2）。
// 按 rune 边界截断，绝不切碎多字节字符或代理对，产出始终是合法 UTF-8。max<=0 返回空串。
func clampField(s string, max int) string {
	if max <= 0 {
		return ""
	}
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xFFFF {
			w = 2
		}
		if units+w > max {
			return s[:i]
		}
		units += w
	}
	return s
}

// clampSlice 复制字符串切片并把元素数截到最多 max（对齐 X 端 tags / frameworks 的数组
// 上限）。保留原有深拷贝语义，避免与来源切片共享底层数组。
func clampSlice(in []string, max int) []string {
	if max >= 0 && len(in) > max {
		in = in[:max]
	}
	return append([]string(nil), in...)
}

func FromAssets(assets []*models.Asset, observedAt time.Time) []hae.IngestAsset {
	out := make([]hae.IngestAsset, 0, len(assets))
	for _, asset := range assets {
		if converted, ok := FromAsset(asset, observedAt); ok {
			out = append(out, converted)
		}
	}
	return out
}

func FromAsset(asset *models.Asset, observedAt time.Time) (hae.IngestAsset, bool) {
	if asset == nil {
		return hae.IngestAsset{}, false
	}
	if asset.Source == "zerozone-code" && asset.Raw["code_important"] == "true" {
		if strings.TrimSpace(asset.URL) == "" {
			return hae.IngestAsset{}, false
		}
		return hae.IngestAsset{Type: "leak", URL: clampField(asset.URL, maxURLLen), Title: clampField(asset.Title, maxTitleLen),
			Org: clampField(asset.Org, maxOrgLen), Risk: "medium", Tags: clampSlice(asset.Tags, maxTags),
			FirstSeen: observedAt.UTC().Format(time.RFC3339), LastSeen: observedAt.UTC().Format(time.RFC3339),
			Extra: map[string]any{"collector_source": asset.Source, "code_findings": asset.Raw["code_findings"], "evidence_only": true, "live_credentials_verified": false}, Raw: asset.Raw}, true
	}
	if typ := asset.MobileAssetType(); typ != "" {
		if asset.MobileIdentity() == "" {
			return hae.IngestAsset{}, false
		}
		first := observedAt.UTC()
		if !asset.Created.IsZero() {
			first = asset.Created.UTC()
		}
		extra := map[string]any{"collector_source": asset.Source, "asset_type": typ, "mobile_identity": asset.MobileIdentity()}
		for key, value := range asset.Raw {
			extra[key] = value
		}
		return hae.IngestAsset{Type: typ, Title: clampField(asset.Title, maxTitleLen), Org: clampField(asset.Org, maxOrgLen),
			Tags: clampSlice(asset.Tags, maxTags), Risk: "info", ICP: clampField(asset.ICP, maxICPLen),
			FirstSeen: first.Format(time.RFC3339), LastSeen: observedAt.UTC().Format(time.RFC3339), Extra: extra, Raw: asset.Raw}, true
	}
	host := strings.TrimSpace(asset.Host)
	protocol := strings.ToLower(strings.TrimSpace(asset.Protocol))
	port := asset.Port
	if parsed, err := url.Parse(strings.TrimSpace(asset.URL)); err == nil && parsed.Hostname() != "" {
		if host == "" {
			host = strings.ToLower(parsed.Hostname())
		}
		if protocol == "" {
			protocol = strings.ToLower(parsed.Scheme)
		}
		if port == 0 {
			port = URLPort(parsed)
		}
	}
	if host == "" {
		host = strings.TrimSpace(asset.Domain)
	}
	if host == "" && strings.TrimSpace(asset.IP) == "" && strings.TrimSpace(asset.URL) == "" && strings.TrimSpace(asset.ASN) == "" {
		return hae.IngestAsset{}, false
	}
	domain := strings.TrimSpace(asset.Domain)
	firstSeen := observedAt.UTC()
	if !asset.Created.IsZero() {
		firstSeen = asset.Created.UTC()
	}
	lastSeen := observedAt.UTC()
	if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(asset.UpdateTime)); err == nil {
		lastSeen = parsed.UTC()
	}
	extra := map[string]any{
		"collector_source": asset.Source,
		"service":          asset.Service,
		"products":         asset.Products,
		"os":               asset.OS,
		"isp":              asset.ISP,
		"cert_subject":     asset.CertSubject,
		"cert_issuer":      asset.CertIssuer,
		"cert_domains":     asset.CertDomains,
		"jarm":             asset.JARM,
		"ja3s":             asset.JA3S,
		"favicon_hash":     asset.FaviconHash,
	}
	// 出站前按 X(AssetX) ingest 的字段上限做安全截断（见上方常量说明），避免单条越界
	// 触发平台端整批 zod 校验 400。
	return hae.IngestAsset{
		Type: AssetType(asset, host), Host: clampField(host, maxHostLen), Domain: clampField(domain, maxDomainLen),
		IP: clampField(strings.TrimSpace(asset.IP), maxIPLen), Port: port, Protocol: clampField(protocol, maxProtocolLen),
		URL: clampField(strings.TrimSpace(asset.URL), maxURLLen), Title: clampField(asset.Title, maxTitleLen), Server: clampField(asset.Server, maxServerLen),
		Frameworks: clampSlice(asset.Products, maxFrameworks), CNAME: asset.Raw["cname"],
		Cert: map[string]any{"subject": asset.CertSubject, "issuer": asset.CertIssuer, "domains": asset.CertDomains},
		Org:  clampField(asset.Org, maxOrgLen), Country: clampField(asset.Country, maxGeoLen), Province: clampField(asset.Province, maxGeoLen), City: clampField(asset.City, maxGeoLen),
		ASN: clampField(asset.ASN, maxASNLen), ICP: clampField(asset.ICP, maxICPLen), Risk: "info", Tags: clampSlice(asset.Tags, maxTags),
		Scope: clampField(Scope(domain, host), maxScopeLen), FirstSeen: firstSeen.Format(time.RFC3339), LastSeen: lastSeen.Format(time.RFC3339),
		Extra: extra, Raw: asset.Raw,
	}, true
}

func AssetType(asset *models.Asset, host string) string {
	if strings.TrimSpace(asset.URL) != "" || strings.Contains(strings.ToLower(asset.Protocol), "http") {
		return "web"
	}
	if asset.Port > 0 || strings.TrimSpace(asset.Service) != "" {
		return "service"
	}
	if strings.TrimSpace(asset.IP) != "" && (host == "" || net.ParseIP(host) != nil) {
		return "ip"
	}
	if strings.TrimSpace(asset.Domain) != "" && !strings.EqualFold(strings.TrimSpace(asset.Domain), host) {
		return "subdomain"
	}
	if strings.Contains(host, ".") && net.ParseIP(host) == nil {
		return "domain"
	}
	return "other"
}

func Scope(domain, host string) string {
	for _, candidate := range []string{domain, host} {
		candidate = strings.Trim(strings.ToLower(strings.TrimSpace(candidate)), ".")
		if candidate == "" || net.ParseIP(candidate) != nil {
			continue
		}
		if parsedHost, _, err := net.SplitHostPort(candidate); err == nil {
			candidate = parsedHost
		}
		if root := core.RootDomain(candidate); root != "" {
			return root
		}
	}
	return ""
}

func URLPort(parsed *url.URL) int {
	if parsed == nil {
		return 0
	}
	if raw := parsed.Port(); raw != "" {
		port, _ := strconv.Atoi(raw)
		return port
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

func FromJSCrawl(result *jscrawl.Result, observedAt time.Time) []hae.IngestAsset {
	if result == nil {
		return nil
	}
	mapByScript := make(map[string]string, len(result.SourceMaps))
	for _, sourceMap := range result.SourceMaps {
		if sourceMap != nil && sourceMap.URL != "" {
			mapByScript[javascriptURLKey(sourceMap.URL, true)] = sourceMap.URL
		}
	}
	structuredJS := make(map[string]*jscrawl.JavaScriptFile, len(result.JavaScript))
	for _, script := range result.JavaScript {
		if script != nil && strings.TrimSpace(script.URL) != "" {
			structuredJS[script.URL] = script
		}
	}
	inlineByPage := make(map[string][]*jscrawl.InlineScript)
	for _, script := range result.InlineScripts {
		if script == nil || strings.TrimSpace(script.PageURL) == "" {
			continue
		}
		inlineByPage[script.PageURL] = append(inlineByPage[script.PageURL], script)
	}
	routesBySource := make(map[string][]map[string]any)
	unattributedRoutes := make([]map[string]any, 0)
	for _, route := range result.Routes {
		if route == nil || strings.TrimSpace(route.Value) == "" {
			continue
		}
		// 指向确定无价值第三方 host（W3C/备案/统计/字体 CDN 命名空间）的绝对 URL 端点，
		// 会被 AssetX 挖进 external_urls 形成外链噪声，推送前直接丢弃。见 IsNoiseHost。
		if isNoiseExternalRoute(route) {
			continue
		}
		// 静态资源引用（图片/字体/css/图标）无攻击面，会被 AssetX 的 collectUrls 挖进
		// asset_paths（同 host）或 external_urls（异 host）成噪声，route 级丢弃。.js/.mjs
		// 刻意不在此列——前端 chunk 暴露路由/框架是情报，仅由 isThirdPartyScriptRef 滤第三方。
		if isStaticAssetURL(route.Value) {
			continue
		}
		if len(route.Sources) == 0 {
			unattributedRoutes = append(unattributedRoutes, routeForAssetX(route, ""))
			continue
		}
		for _, source := range route.Sources {
			// 第三方 CDN 脚本引用（绝对 .js/.mjs 且 host≠页面host）在 AssetX 会被挖成一堆
			// is_key=0 的第三方 JS 噪声（统计/CDN 埋点，非目标代码，无 body 无从判价值），
			// 推送前丢弃；本站脚本与第三方非脚本端点（API 等）不受影响。见 isThirdPartyScriptRef。
			if isThirdPartyScriptRef(route.Value, source) {
				continue
			}
			routesBySource[source] = append(routesBySource[source], routeForAssetX(route, source))
		}
	}
	observed := observedAt.UTC().Format(time.RFC3339)
	out := make([]hae.IngestAsset, 0, len(result.Pages))
	appendTag := func(tags []string, value string) []string {
		for _, existing := range tags {
			if existing == value {
				return tags
			}
		}
		return append(tags, value)
	}
	for _, page := range result.Pages {
		if page != nil && page.Source == "client-artifact" {
			continue
		}
		if page == nil || strings.TrimSpace(page.URL) == "" {
			continue
		}
		if page.Source == "client-artifact" {
			continue
		}
		// 样式表/图片/字体照旧爬、照旧参与引用关系，但不登记成独立资产（见 IsStaticAssetPage）。
		if IsStaticAssetPage(page) {
			continue
		}
		parsed, err := url.Parse(page.URL)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		extra := map[string]any{
			"collector":       "ghost-jscrawl",
			"page_source":     page.Source,
			"depth":           page.Depth,
			"content_type":    page.ContentType,
			"body_sha256":     page.BodySHA256,
			"reference_count": len(page.References),
			"finding_count":   len(page.Matches),
			"hae_match_count": len(page.HaEMatches),
		}
		if strings.HasSuffix(strings.ToLower(parsed.Path), ".js") || strings.HasSuffix(strings.ToLower(parsed.Path), ".mjs") || strings.Contains(strings.ToLower(page.ContentType), "javascript") || page.Source == "js" {
			credentials := 0
			for _, m := range page.Matches {
				if m != nil && m.Type == "secret" {
					credentials++
				}
			}
			for _, m := range page.HaEMatches {
				if m.CredentialKind != "" {
					credentials++
				}
			}
			extra["script_response"] = map[string]any{"url": page.URL, "content_type": page.ContentType, "body_is_html": page.BodyIsHTML, "status": page.Status, "noise_reason": jscrawl.JavaScriptResponseIssue(page), "external_dependency": page.ExternalDependency, "credential_count": credentials}
		}
		if len(page.Discoveries) > 0 {
			extra["application_discoveries"] = page.Discoveries
		}
		if len(page.SharedAnalysisSources) > 0 {
			extra["shared_analysis_sources"] = page.SharedAnalysisSources
		}
		if page.ResponseAssessment.Layer != "" {
			extra["response_assessment"] = page.ResponseAssessment
		}
		if page.Rendered {
			extra["rendered_html_sha256"] = page.RenderedSHA256
			extra["dynamic_browser"] = true
		}
		if len(page.RuntimeEndpoints) > 0 {
			extra["runtime_endpoints"] = page.RuntimeEndpoints
		}
		if page.BrowserError != "" {
			extra["browser_error"] = page.BrowserError
		}
		if len(page.APIDocuments) > 0 {
			extra["api_documents"] = page.APIDocuments
		}
		if len(page.DiscoveryErrors) > 0 {
			extra["discovery_errors"] = page.DiscoveryErrors
		}
		pageRoutes := append([]map[string]any(nil), routesBySource[page.URL]...)
		if len(out) == 0 && len(unattributedRoutes) > 0 {
			pageRoutes = append(pageRoutes, unattributedRoutes...)
		}
		if len(pageRoutes) > 0 {
			extra["routes"] = pageRoutes
			extra["route_count"] = len(pageRoutes)
		}
		tags := []string{"js-intel"}
		if inlineScripts := inlineByPage[page.URL]; len(inlineScripts) > 0 {
			items := make([]any, 0, len(inlineScripts))
			keyCount := 0
			for _, inline := range inlineScripts {
				if inline == nil {
					continue
				}
				if inline.IsKey {
					keyCount++
				}
				items = append(items, map[string]any{
					"page_url": inline.PageURL, "index": inline.Index, "type": inline.Type,
					"sha256": inline.BodySHA256, "size": inline.BodyLen,
					"endpoint_count": inline.EndpointCount, "builtin_matches": inline.BuiltinMatches,
					"hae_matches": inline.HaEMatches, "important": inline.IsKey,
					"key_score": inline.KeyScore, "reasons": inline.Reasons,
				})
			}
			if len(items) > 0 {
				extra["inline_scripts"] = items
				extra["inline_script_count"] = len(items)
				tags = appendTag(tags, "inline-javascript")
				if keyCount > 0 {
					tags = appendTag(tags, "key-js")
				}
			}
		}
		if IsJavaScriptPage(page) {
			endpointCount := 0
			for _, match := range page.Matches {
				if match != nil && match.Type == "endpoint" {
					endpointCount++
				}
			}
			sourceMapURL := mapByScript[javascriptURLKey(page.URL, false)]
			important := len(page.HaEMatches) > 0 || len(page.Matches) > 0 || sourceMapURL != ""
			keyScore := 0
			var keyReasons []string
			if structured := structuredJS[page.URL]; structured != nil {
				endpointCount = structured.EndpointCount
				important = structured.IsKey
				keyScore = structured.KeyScore
				keyReasons = append([]string(nil), structured.Reasons...)
				if structured.SourceMapURL != "" {
					sourceMapURL = structured.SourceMapURL
				}
			}
			script := map[string]any{
				"url": page.URL, "sha256": page.BodySHA256, "size": page.BodyLen,
				"endpoint_count": endpointCount, "important": important,
				"key_score": keyScore, "reasons": keyReasons,
			}
			if sourceMapURL != "" {
				script["source_map"] = sourceMapURL
			}
			extra["js_files"] = []any{script}
			tags = appendTag(tags, "javascript")
			if important {
				tags = appendTag(tags, "key-js")
			}
		}
		if page.Err != "" {
			extra["fetch_error"] = page.Err
		}
		scope := Scope("", host)
		out = append(out, hae.IngestAsset{
			Type: "web", Host: host, Domain: scope, Port: URLPort(parsed), Protocol: strings.ToLower(parsed.Scheme),
			URL: page.URL, StatusCode: page.Status, BodySize: int64(page.BodyLen), Risk: "info", Tags: tags,
			Scope: scope, FirstSeen: observed, LastSeen: observed, Extra: extra,
		})
	}
	return out
}

func routeForAssetX(route *jscrawl.Route, source string) map[string]any {
	item := map[string]any{
		"value": route.Value, "kind": route.Kind, "methods": route.Methods,
		"parameters": route.Parameters, "rules": route.Rules,
	}
	if resolved := resolveRouteURL(source, route.Value); resolved != "" {
		item["resolved_url"] = resolved
	}
	return item
}

func resolveRouteURL(source, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.Contains(value, "{") || strings.Contains(value, "/:") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return ""
	}
	if parsed.Scheme == "http" || parsed.Scheme == "https" {
		return parsed.String()
	}
	base, err := url.Parse(strings.TrimSpace(source))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" {
		return ""
	}
	return base.ResolveReference(parsed).String()
}

// isNoiseExternalRoute 报告一条 route 是否指向确定无情报价值的第三方 host。这类 route 的
// value 是绝对 URL（由 absolute_url 端点规则从页面 xmlns/<link>/<a>/<script src> 里提取），
// host 必然与被测资产不同，会被 AssetX 的 URL 提取器挖进 external_urls 表。相对路径端点
// （host 同资产、归入 asset_paths）解析不出绝对 host，恒为 false，不受影响。
func isNoiseExternalRoute(route *jscrawl.Route) bool {
	if route == nil {
		return false
	}
	host := absoluteURLHost(route.Value)
	return host != "" && IsNoiseHost(host)
}

// absoluteURLHost 仅在 raw 为带 http/https scheme 的绝对 URL 时返回其小写 host，否则返回空串。
func absoluteURLHost(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// isThirdPartyScriptRef 报告 routeValue 是否是「指向第三方 host 的绝对 .js/.mjs 脚本 URL」。
// pageURL 是发现该 route 的页面。本站脚本（host 相同）保留——那是目标自身代码；第三方脚本
// （host 不同，如 CDN/统计埋点）会在 AssetX 被挖成 is_key=0 的 JS 噪声，丢弃。非脚本 URL
// （第三方 API 端点等）与页面 host 未知的情况一律保留，避免误伤真实攻击面。
func isThirdPartyScriptRef(routeValue, pageURL string) bool {
	host := absoluteURLHost(routeValue)
	if host == "" || !isScriptURL(routeValue) {
		return false
	}
	pageHost := absoluteURLHost(pageURL)
	if pageHost == "" {
		return false
	}
	return host != pageHost
}

// isScriptURL 报告 URL 的路径是否以 .js/.mjs 结尾（忽略 query/fragment）。
func isScriptURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p := strings.ToLower(parsed.Path)
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs")
}

// isStaticAssetURL 报告 URL/path 的后缀是否为静态资源（图片/字体/css/图标/媒体）。只看
// path 后缀，忽略 query/fragment；复用 IsStaticAssetPage 所用的 staticAssetExts 列表。route
// 层用它把 <img>/<link>/背景图 等静态资源引用挡在推送外，免得被 AssetX 的 collectUrls 挖进
// asset_paths（同 host）/external_urls（异 host）成噪声（生产实测 asset_paths 中约 9.5 万行/4%）。
// .js/.mjs 刻意不在 staticAssetExts 里——那是前端 chunk、暴露路由与框架，属情报。
func isStaticAssetURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	p := strings.ToLower(parsed.Path)
	for _, ext := range staticAssetExts {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func javascriptURLKey(raw string, trimMap bool) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	if trimMap && strings.HasSuffix(strings.ToLower(parsed.Path), ".map") {
		parsed.Path = parsed.Path[:len(parsed.Path)-len(".map")]
	}
	return parsed.String()
}

func IsJavaScriptPage(page *jscrawl.Page) bool {
	if page == nil || jscrawl.JavaScriptResponseIssue(page) != "" {
		return false
	}
	contentType := strings.ToLower(page.ContentType)
	if page.Source == "js" || strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript") {
		return true
	}
	parsed, err := url.Parse(page.URL)
	if err != nil {
		return false
	}
	lowerPath := strings.ToLower(parsed.Path)
	return strings.HasSuffix(lowerPath, ".js") || strings.HasSuffix(lowerPath, ".mjs")
}

var staticContentTypes = []string{
	"text/css", "image/", "font/", "audio/", "video/",
	"application/font", "application/x-font", "application/vnd.ms-fontobject",
}

var staticAssetExts = []string{
	".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg",
	".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mp3", ".webm",
}

// 样式表、图片、字体这类静态资源即使被爬到，也不该登记成独立资产。它们没有业务逻辑，
// 规则命中几乎全是误报 —— 生产实测 CSS 上 74170 条命中里 96% 是 Linkfinder/All URL
// 从背景图路径和注释外链里提出来的 URL，连 Swiper 轮播库注释里的 "Basic Swiper"
// 都被当成了 Authorization Header。它们还会在资产库里抢走 host 的代表资产位置，
// 让列表显示一个 3.2MB 的文件体积、标题空白。
//
// 判断以 Content-Type 为准，后缀只在服务端没给类型时兜底：URL 以 .css 结尾却返回
// XML 的，多半是对象存储开着目录列表（实测撞到过 <Key>...</Key> 的 ListBucketResult），
// 那是真发现，不能按后缀误杀。JS 不在此列 —— 它带着端点和密钥情报，照旧登记。
//
// 站点根地址永远留下：那是主机本身、是探活结果，不是从别的页面上爬下来的文件。
// 生产实测有 180 台主机的首页直接返回图片 —— pcookie.1688.com 是 image/gif 埋点像素、
// appwos.58.com 是 ico，按静态资源丢掉等于整台主机从资产里消失。
func IsStaticAssetPage(page *jscrawl.Page) bool {
	if page == nil {
		return false
	}
	parsed, err := url.Parse(page.URL)
	if err == nil {
		if path := parsed.Path; path == "" || path == "/" {
			return false
		}
	}
	if contentType := strings.ToLower(strings.TrimSpace(page.ContentType)); contentType != "" {
		for _, prefix := range staticContentTypes {
			if strings.HasPrefix(contentType, prefix) {
				return true
			}
		}
		return false
	}
	if err != nil {
		return false
	}
	lowerPath := strings.ToLower(parsed.Path)
	for _, ext := range staticAssetExts {
		if strings.HasSuffix(lowerPath, ext) {
			return true
		}
	}
	return false
}
