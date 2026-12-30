package assetx

import (
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestFromAssetPreservesStandardAndCollectorFields(t *testing.T) {
	observed := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	asset := models.NewAsset().WithURL("https://api.example.com/path").WithIP("192.0.2.10").WithProduct("nginx")
	asset.Source = "fofa"
	asset.Title = "API"
	asset.Raw = map[string]string{"cname": "edge.example.net"}
	converted, ok := FromAsset(asset, observed)
	if !ok {
		t.Fatal("asset was dropped")
	}
	if converted.Type != "web" || converted.Host != "api.example.com" || converted.Port != 443 || converted.Protocol != "https" {
		t.Fatalf("identity=%+v", converted)
	}
	if converted.Scope != "example.com" || converted.CNAME != "edge.example.net" || len(converted.Frameworks) != 1 {
		t.Fatalf("mapping=%+v", converted)
	}
	extra, ok := converted.Extra.(map[string]any)
	if !ok || extra["collector_source"] != "fofa" {
		t.Fatalf("extra=%#v", converted.Extra)
	}
}

func TestHistoricalBusinessPathsSurviveAssetXConversion(t *testing.T) {
	observed := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	for _, path := range []string{"/products/", "/support/", "/legacy/list.aspx"} {
		address := "https://app.example.test" + path
		asset := models.NewAsset().WithURL(address).WithSource("wayback").WithTags("historical", "historical-path")
		asset.PopulateURLIdentity()
		asset.WithRaw("historical_category", "business_path").WithRaw("historical_retention", "business_path_inventory").WithRaw("digest", "SHARED-CONTENT")
		converted, ok := FromAsset(asset, observed)
		if !ok || converted.URL != address || converted.Host != "app.example.test" {
			t.Fatalf("historical path lost: %+v", converted)
		}
		extra, ok := converted.Extra.(map[string]any)
		raw, rawOK := converted.Raw.(map[string]string)
		if !ok || extra["collector_source"] != "wayback" || !rawOK || raw["historical_retention"] != "business_path_inventory" {
			t.Fatalf("path evidence lost: %#v", converted.Extra)
		}
	}
}

func TestFromJSCrawlReportsKeyScriptHashAndSourceMap(t *testing.T) {
	observed := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	hash := strings.Repeat("a", 64)
	result := &jscrawl.Result{
		Pages: []*jscrawl.Page{{
			URL: "https://app.example.com/static/main.js?v=1", Source: "js", Status: 200,
			ContentType: "application/javascript", BodyLen: 4096, BodySHA256: hash,
			Matches:    []*jscrawl.Match{{Type: "endpoint", Rule: "api_path", Value: "/api/v1"}},
			HaEMatches: []hae.Match{{RuleKey: "hae_test", Name: "Test"}},
		}},
		SourceMaps: []*jscrawl.SourceMapInfo{{URL: "https://app.example.com/static/main.js.map"}},
		JavaScript: []*jscrawl.JavaScriptFile{{
			URL: "https://app.example.com/static/main.js?v=1", IsKey: true, KeyScore: 55,
			Reasons: []string{"filename_entrypoint", "builtin_endpoints"}, EndpointCount: 3,
			SourceMapURL: "https://app.example.com/static/main.js.map",
		}},
		InlineScripts: []*jscrawl.InlineScript{{
			PageURL: "https://app.example.com/static/main.js?v=1", Index: 0, Type: "classic", BodyLen: 128,
			BodySHA256: strings.Repeat("b", 64), IsKey: true, KeyScore: 45,
			EndpointCount: 1, BuiltinMatches: 1,
		}},
		Routes: []*jscrawl.Route{{
			Value: "/api/v1/users?limit=20", Kind: "api", Methods: []string{"GET"},
			Sources: []string{"https://app.example.com/static/main.js?v=1"}, Parameters: []string{"limit"},
		}},
	}
	assets := FromJSCrawl(result, observed)
	if len(assets) != 1 {
		t.Fatalf("assets=%+v", assets)
	}
	asset := assets[0]
	if asset.Scope != "example.com" || asset.BodySize != 4096 || asset.StatusCode != 200 {
		t.Fatalf("asset=%+v", asset)
	}
	if !contains(asset.Tags, "javascript") || !contains(asset.Tags, "key-js") {
		t.Fatalf("tags=%v", asset.Tags)
	}
	extra := asset.Extra.(map[string]any)
	files, ok := extra["js_files"].([]any)
	if !ok || len(files) != 1 {
		t.Fatalf("js_files=%#v", extra["js_files"])
	}
	script := files[0].(map[string]any)
	if script["sha256"] != hash || script["endpoint_count"] != 3 || script["important"] != true || script["key_score"] != 55 {
		t.Fatalf("script=%#v", script)
	}
	if script["source_map"] != "https://app.example.com/static/main.js.map" {
		t.Fatalf("source_map=%#v", script["source_map"])
	}
	inline, ok := extra["inline_scripts"].([]any)
	if !ok || len(inline) != 1 || inline[0].(map[string]any)["important"] != true {
		t.Fatalf("inline_scripts=%#v", extra["inline_scripts"])
	}
	routes := extra["routes"].([]map[string]any)
	if len(routes) != 1 || routes[0]["resolved_url"] != "https://app.example.com/api/v1/users?limit=20" {
		t.Fatalf("routes=%#v", routes)
	}
}

// 指向噪声第三方 host（W3C/字体 CDN/统计埋点）的绝对 URL 端点会被 AssetX 挖进 external_urls
// 形成外链噪声，必须在推送前过滤掉；真实第三方外链与相对端点则原样保留。
func TestFromJSCrawlFiltersNoiseExternalRoutes(t *testing.T) {
	observed := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	pageURL := "https://target.example.com/"
	result := &jscrawl.Result{
		Pages: []*jscrawl.Page{{
			URL: pageURL, Source: "seed", Status: 200, ContentType: "text/html; charset=utf-8", BodyLen: 2048,
		}},
		Routes: []*jscrawl.Route{
			// 噪声第三方 host —— 应被过滤（有 source，走 routesBySource 分支）
			{Value: "http://www.w3.org/1999/xhtml", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			{Value: "https://fonts.googleapis.com/css?family=Roboto", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 无 source 的噪声 —— 也应被过滤（走 unattributedRoutes 分支）
			{Value: "https://hm.baidu.com/hm.js?abcdef", Kind: "url", Rules: []string{"absolute_url"}},
			// 真实第三方外链（不在黑名单）—— 保留
			{Value: "https://api.partner.com/v1/data", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 相对端点（host 同资产、归入 asset_paths）—— 保留
			{Value: "/api/users", Kind: "api", Methods: []string{"GET"}, Sources: []string{pageURL}, Rules: []string{"api_path"}},
		},
	}
	assets := FromJSCrawl(result, observed)
	if len(assets) != 1 {
		t.Fatalf("assets=%+v", assets)
	}
	extra := assets[0].Extra.(map[string]any)
	routes, _ := extra["routes"].([]map[string]any)
	got := make(map[string]bool, len(routes))
	for _, r := range routes {
		got[r["value"].(string)] = true
	}
	for _, noise := range []string{
		"http://www.w3.org/1999/xhtml",
		"https://fonts.googleapis.com/css?family=Roboto",
		"https://hm.baidu.com/hm.js?abcdef",
	} {
		if got[noise] {
			t.Fatalf("噪声 route 未被过滤: %s（routes=%#v）", noise, routes)
		}
	}
	if !got["https://api.partner.com/v1/data"] || !got["/api/users"] {
		t.Fatalf("正常 route 被误删: routes=%#v", routes)
	}
	if extra["route_count"] != 2 {
		t.Fatalf("route_count=%v want 2", extra["route_count"])
	}
}

// 第三方 CDN 脚本引用（绝对 .js/.mjs 且 host≠页面host）会在 AssetX 侧被挖成一堆 is_key=0
// 的第三方 JS 噪声（jsDelivr/unpkg 等公共库、统计埋点，非目标自身代码，无 body 无从判价值），
// 必须在推送前过滤；本站脚本（目标代码）与第三方非脚本端点（真实攻击面）则原样保留。
func TestFromJSCrawlFiltersThirdPartyScriptRefs(t *testing.T) {
	observed := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	pageURL := "https://target.example.com/"
	result := &jscrawl.Result{
		Pages: []*jscrawl.Page{{
			URL: pageURL, Source: "seed", Status: 200, ContentType: "text/html; charset=utf-8", BodyLen: 2048,
		}},
		Routes: []*jscrawl.Route{
			// 第三方 .js（host≠页面host）—— 过滤
			{Value: "https://cdn.jsdelivr.net/npm/vue/dist/vue.min.js", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 第三方 .mjs（带 query，仍按路径后缀判定）—— 过滤
			{Value: "https://unpkg.com/three/build/three.module.mjs?module", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 本站 .js（host==页面host）—— 保留（目标自身代码）
			{Value: "https://target.example.com/static/app.js", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 第三方非脚本端点（API）—— 保留（真实攻击面，不是脚本引用）
			{Value: "https://api.partner.com/v1/data", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
		},
	}
	assets := FromJSCrawl(result, observed)
	if len(assets) != 1 {
		t.Fatalf("assets=%+v", assets)
	}
	extra := assets[0].Extra.(map[string]any)
	routes, _ := extra["routes"].([]map[string]any)
	got := make(map[string]bool, len(routes))
	for _, r := range routes {
		got[r["value"].(string)] = true
	}
	for _, noise := range []string{
		"https://cdn.jsdelivr.net/npm/vue/dist/vue.min.js",
		"https://unpkg.com/three/build/three.module.mjs?module",
	} {
		if got[noise] {
			t.Fatalf("第三方脚本 route 未被过滤: %s（routes=%#v）", noise, routes)
		}
	}
	if !got["https://target.example.com/static/app.js"] {
		t.Fatalf("本站脚本被误删: routes=%#v", routes)
	}
	if !got["https://api.partner.com/v1/data"] {
		t.Fatalf("第三方 API 端点被误删: routes=%#v", routes)
	}
	if extra["route_count"] != 2 {
		t.Fatalf("route_count=%v want 2", extra["route_count"])
	}
}

// 静态资源引用（图片/字体/css/图标）无攻击面，会被 AssetX 的 collectUrls 挖进 asset_paths
// （同 host）或 external_urls（异 host）成噪声，必须在推送前按后缀过滤；业务路径、本站 .js
// 前端 chunk（情报）与第三方非脚本端点（攻击面）则保留。
func TestFromJSCrawlFiltersStaticAssetRoutes(t *testing.T) {
	observed := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	pageURL := "https://target.example.com/"
	result := &jscrawl.Result{
		Pages: []*jscrawl.Page{{
			URL: pageURL, Source: "seed", Status: 200, ContentType: "text/html; charset=utf-8", BodyLen: 2048,
		}},
		Routes: []*jscrawl.Route{
			// 静态资源 —— 过滤（同 host 相对图片/css、异 host 绝对图片都算，带 query 也认后缀）
			{Value: "/images/logo.gif", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			{Value: "/assets/app.css?v=3", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			{Value: "https://cdn.example.net/lib/photo.png", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 第三方 .js —— 由 isThirdPartyScriptRef 过滤（.js 不在静态列表，验证两条过滤不打架）
			{Value: "https://cdn.jsdelivr.net/npm/vue/dist/vue.min.js", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 本站 .js —— 保留（前端 chunk 情报，静态过滤刻意不碰 .js）
			{Value: "https://target.example.com/static/app.js", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
			// 业务路径 —— 保留
			{Value: "/api/orders", Kind: "api", Methods: []string{"GET"}, Sources: []string{pageURL}, Rules: []string{"api_path"}},
			// 第三方非脚本端点 —— 保留（真实攻击面）
			{Value: "https://api.partner.com/v1/data", Kind: "url", Sources: []string{pageURL}, Rules: []string{"absolute_url"}},
		},
	}
	assets := FromJSCrawl(result, observed)
	if len(assets) != 1 {
		t.Fatalf("assets=%+v", assets)
	}
	extra := assets[0].Extra.(map[string]any)
	routes, _ := extra["routes"].([]map[string]any)
	got := make(map[string]bool, len(routes))
	for _, r := range routes {
		got[r["value"].(string)] = true
	}
	for _, noise := range []string{
		"/images/logo.gif",
		"/assets/app.css?v=3",
		"https://cdn.example.net/lib/photo.png",
		"https://cdn.jsdelivr.net/npm/vue/dist/vue.min.js",
	} {
		if got[noise] {
			t.Fatalf("噪声 route 未被过滤: %s（routes=%#v）", noise, routes)
		}
	}
	for _, keep := range []string{
		"https://target.example.com/static/app.js",
		"/api/orders",
		"https://api.partner.com/v1/data",
	} {
		if !got[keep] {
			t.Fatalf("有价值 route 被误删: %s（routes=%#v）", keep, routes)
		}
	}
	if extra["route_count"] != 3 {
		t.Fatalf("route_count=%v want 3", extra["route_count"])
	}
}

// 样式表/图片/字体不该登记成独立资产：它们在资产库里会抢走 host 的代表资产位置
// （生产上 10.1% 的 host 因此显示成一个几 MB 的文件、标题空白），带来的规则命中
// 96% 又是从背景图路径里提出来的 URL。但判断必须以 Content-Type 为准 ——
// .css 结尾却返回 XML 的是对象存储的目录列表，属于真发现，不能误杀。
func TestFromJSCrawlSkipsStaticAssetsButKeepsMisleadingExtensions(t *testing.T) {
	observed := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	page := func(u, contentType string) *jscrawl.Page {
		return &jscrawl.Page{URL: u, Status: 200, ContentType: contentType, BodyLen: 1024}
	}
	result := &jscrawl.Result{Pages: []*jscrawl.Page{
		page("https://app.example.com/", "text/html; charset=utf-8"),
		page("https://app.example.com/static/main.js", "application/javascript"),
		page("https://app.example.com/static/app.css", "text/css; charset=utf-8"),
		page("https://app.example.com/img/logo.png", "image/png"),
		page("https://app.example.com/f/x.woff2", "font/woff2"),
		// 服务端没给 Content-Type，只能按后缀兜底
		page("https://app.example.com/theme/dark.css", ""),
		// 对象存储开着目录列表，后缀骗人 —— 必须留下
		page("https://bucket.example.com/assets/adv.css", "application/xml"),
	}}

	assets := FromJSCrawl(result, observed)
	got := make([]string, 0, len(assets))
	for _, asset := range assets {
		got = append(got, asset.URL)
	}
	want := []string{
		"https://app.example.com/",
		"https://app.example.com/static/main.js",
		"https://bucket.example.com/assets/adv.css",
	}
	if len(got) != len(want) {
		t.Fatalf("urls=%v want=%v", got, want)
	}
	for i, url := range want {
		if got[i] != url {
			t.Fatalf("urls[%d]=%q want %q (all=%v)", i, got[i], url, got)
		}
	}
}

func TestIsStaticAssetPage(t *testing.T) {
	cases := []struct {
		url, contentType string
		want             bool
	}{
		{"https://a.example.com/app.css", "text/css", true},
		{"https://a.example.com/logo.svg", "image/svg+xml", true},
		{"https://a.example.com/f.woff2", "font/woff2", true},
		{"https://a.example.com/f.eot", "application/vnd.ms-fontobject", true},
		{"https://a.example.com/theme.css", "", true},                // 无 Content-Type，按后缀
		{"https://a.example.com/list.css", "application/xml", false}, // 后缀骗人，类型说了算
		{"https://a.example.com/main.js", "application/javascript", false},
		{"https://a.example.com/", "text/html", false},
		{"https://a.example.com/api/user", "", false},
		// 站点根地址是主机本身，首页吐图片也要留 —— 生产上 180 台主机是这样
		{"https://pcookie.example.com/", "image/gif", false},
		{"https://appwos.example.com", "image/vnd.microsoft.icon", false},
		{"https://v6.example.com/", "video/mp4", false},
		{"https://a.example.com/?from=cdn", "image/png", false},
		{"https://a.example.com/logo.gif", "image/gif", true}, // 根之外照挡不误
	}
	for _, c := range cases {
		got := IsStaticAssetPage(&jscrawl.Page{URL: c.url, ContentType: c.contentType})
		if got != c.want {
			t.Fatalf("IsStaticAssetPage(%q, %q)=%v want %v", c.url, c.contentType, got, c.want)
		}
	}
	if IsStaticAssetPage(nil) {
		t.Fatal("nil page must not be static")
	}
}

func TestFromAssetsDropsIdentitylessRecords(t *testing.T) {
	assets := FromAssets([]*models.Asset{nil, models.NewAsset(), {ASN: "AS64500"}}, time.Now())
	if len(assets) != 1 || assets[0].ASN != "AS64500" || assets[0].Type != "other" {
		t.Fatalf("assets=%+v", assets)
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
