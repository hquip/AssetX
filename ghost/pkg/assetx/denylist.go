package assetx

import (
	"net"
	"strings"
)

// noiseHosts 是一组确定无情报价值的第三方 host：W3C/OGP/schema 等 XML 命名空间、ICP 备案入口、
// 统计埋点（百度 hm、Google Analytics、GTM）、字体与公共 CDN。被测站点的 HTML 普遍以
// xmlns / <link> / <a href> / <script src> 形式引用它们，Ghost 的 absolute_url 端点规则会把这些
// 绝对 URL 当成“端点”提取，推送后被 AssetX 的 URL 提取器挖进 external_urls 表，形成大量无用外链
// （生产实测约占 external_urls 的 3%、13 万行）。因此在推送前按 host 过滤，使其不再入库。
//
// 这份名单与服务端一次性清理存量所用的黑名单同源，两者需保持一致：新增噪声 host 时两边一起改。
var noiseHosts = map[string]struct{}{
	"www.w3.org": {}, "w3.org": {},
	"beian.miit.gov.cn": {}, "www.beian.gov.cn": {}, "beian.gov.cn": {},
	"hm.baidu.com":             {},
	"www.google-analytics.com": {}, "ssl.google-analytics.com": {}, "google-analytics.com": {},
	"www.googletagmanager.com": {}, "googletagmanager.com": {},
	"fonts.googleapis.com": {}, "fonts.gstatic.com": {},
	"schema.org": {}, "www.schema.org": {},
	"purl.org": {}, "ns.adobe.com": {}, "gmpg.org": {},
	"www.apache.org": {}, "apache.org": {},
	"xmlns.oclc.org": {}, "ogp.me": {}, "www.opengis.net": {},
}

// IsNoiseHost 报告 host 是否属于确定无价值的第三方噪声 host。大小写不敏感，自动剥离端口。
func IsNoiseHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	_, ok := noiseHosts[host]
	return ok
}
