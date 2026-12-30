package login

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/imroc/req/v3"
	"gopkg.in/yaml.v3"
)

// aqcCheckStatus 是 aiqicha cookie 诊断的分类结果。
type aqcCheckStatus int

const (
	aqcOK         aqcCheckStatus = iota // 200 + 有结果，cookie 可用
	aqcCaptcha                          // 302 跳图形验证码，IP+账号被风控
	aqcIPBlocked                        // 无 cookie 也"非法操作"/断连，IP 级风控
	aqcCookieDead                       // 200 但 nologin/无结果，cookie 失效
	aqcDisconnect                       // 连接被 RST(EOF)，多半含 BAIDUID 或网络问题
	aqcUnknown
)

// classifyAQCResponse 把一次 advanceFilterAjax 响应归类。抽成纯函数便于测试。
//
//	status:   HTTP 状态码（0 表示请求出错/断连）
//	body:     响应体
//	location: 302 时的 Location 头
func classifyAQCResponse(status int, body, location string) aqcCheckStatus {
	if status == 0 {
		return aqcDisconnect
	}
	if status == 302 {
		if strings.Contains(location, "captcha") || strings.Contains(location, "wappass") {
			return aqcCaptcha
		}
		return aqcCookieDead
	}
	if status == 200 {
		switch {
		case strings.Contains(body, "resultList"):
			return aqcOK
		case strings.Contains(body, "非法操作"), strings.Contains(body, `"status":-1`):
			return aqcIPBlocked
		case strings.Contains(body, "nologin"), strings.Contains(body, "百度安全验证"):
			return aqcCookieDead
		case strings.Contains(body, "isDidiwei"):
			// 有 isDidiwei 但无 resultList：通常是没带有效登录态的空查询结果。
			return aqcCookieDead
		}
	}
	return aqcUnknown
}

// aqcCheckAdvice 给出每种状态的中文结论与建议。
func aqcCheckAdvice(st aqcCheckStatus) (ok bool, msg string) {
	switch st {
	case aqcOK:
		return true, "✓ Cookie 可用——接口正常返回企业数据，可以直接跑抓取。"
	case aqcCaptcha:
		return false, "✗ 触发百度图形验证码（Cookie 本身有效，是 IP+账号被风控）。\n" +
			"    办法：①换 IP（--proxy 或换手机热点，最快）②浏览器打开 https://aiqicha.baidu.com/ 手动搜一次过掉验证码 ③等几小时让风控消退"
	case aqcIPBlocked:
		return false, "✗ 当前 IP 被风控（无 Cookie 裸请求都返回\"非法操作\"）。\n" +
			"    办法：换 IP（--proxy 或换网络），Cookie 无需重抓。"
	case aqcCookieDead:
		return false, "✗ Cookie 已失效或未登录。\n" +
			"    办法：重新登录 `ghost login --site aiqicha`。"
	case aqcDisconnect:
		return false, "✗ 连接被断开（EOF）。多半是 Cookie 里混入了 BAIDUID（触发 RST），或网络不通。\n" +
			"    办法：重新 `ghost login --site aiqicha` 抓取（会自动过滤 BAIDUID），或检查网络/代理。"
	default:
		return false, "? 未知状态，无法判定。可加 --proxy 换 IP 重试，或重新登录。"
	}
}

// readAQCCookie 从配置文件读取 sources.aiqicha.cookie。
func readAQCCookie(cfgFile string) (string, error) {
	data, err := os.ReadFile(cfgFile)
	if err != nil {
		return "", fmt.Errorf("读配置 %s: %w", cfgFile, err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return "", fmt.Errorf("解析配置: %w", err)
	}
	if len(root.Content) == 0 {
		return "", nil
	}
	sources := findChild(root.Content[0], "sources")
	if sources == nil {
		return "", nil
	}
	aqc := findChild(sources, "aiqicha")
	if aqc == nil {
		return "", nil
	}
	c := findChild(aqc, "cookie")
	if c == nil {
		return "", nil
	}
	return c.Value, nil
}

// findChild 在 mapping 节点里按 key 找 value 节点。
func findChild(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

const aqcCheckUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

// aqcCheckURL 用一个通用关键词构造 advanceFilterAjax 探测 URL。
func aqcCheckURL() string {
	q := url.QueryEscape("科技")
	return "https://www.aiqicha.com/m/advanceFilterAjax?q=" + q + "&t=0&p=1&s=10&f={}"
}

// probeAQC 发一次诊断请求，返回 (status, body, location)。status=0 表示断连。
func probeAQC(cookie, proxy string) (int, string, string) {
	c := req.C()
	c.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
	c.SetTLSFingerprintChrome()
	c.SetRedirectPolicy(req.NoRedirectPolicy()) // 不跟随，才能看到 302 Location
	if proxy != "" {
		c.SetProxyURL(proxy)
	}
	r := c.R().
		SetHeader("User-Agent", aqcCheckUA).
		SetHeader("Referer", "https://www.aiqicha.com/").
		SetHeader("Accept", "application/json, text/plain, */*")
	if cookie != "" {
		r.SetHeader("Cookie", stripBAIDUID(cookie))
	}
	resp, err := r.Get(aqcCheckURL())
	if err != nil || resp == nil {
		return 0, "", ""
	}
	return resp.StatusCode, resp.String(), resp.GetHeader("Location")
}

// stripBAIDUID 剔除 BAIDUID*（与底层抓取一致，避免诊断因 BAIDUID 断连而误判）。
func stripBAIDUID(cookie string) string {
	parts := strings.Split(cookie, ";")
	kept := parts[:0]
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		if !strings.HasPrefix(name, "BAIDUID") {
			kept = append(kept, p)
		}
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.Join(kept, ";"), " "))
}

// runCheck 诊断配置里的 aiqicha cookie 能否拉数据，并给出结论。
func runCheck(cfgFile, proxy string) error {
	cookie, err := readAQCCookie(cfgFile)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\n=== ghost login --check：诊断 aiqicha Cookie ===\n")
	fmt.Fprintf(os.Stderr, "配置文件：%s\n", cfgFile)
	if cookie == "" {
		fmt.Fprintf(os.Stderr, "✗ 配置里没有 aiqicha cookie。请先 `ghost login --site aiqicha`。\n")
		return fmt.Errorf("未配置 aiqicha cookie")
	}
	fmt.Fprintf(os.Stderr, "Cookie：%d 字节\n", len(cookie))
	if proxy != "" {
		fmt.Fprintf(os.Stderr, "代理：%s\n", proxy)
	}

	// 1) 无 cookie 基线：区分"IP 风控"vs"账号验证码"。
	baseStatus, baseBody, _ := probeAQC("", proxy)
	baseBlocked := classifyAQCResponse(baseStatus, baseBody, "") == aqcIPBlocked

	// 2) 带 cookie 实测。
	status, body, loc := probeAQC(cookie, proxy)
	st := classifyAQCResponse(status, body, loc)

	// 无 cookie 都被封 → 明确是 IP 级风控（优先于其它判定）。
	if baseBlocked && (st == aqcCaptcha || st == aqcIPBlocked || st == aqcDisconnect) {
		st = aqcIPBlocked
	}

	fmt.Fprintf(os.Stderr, "探测结果：HTTP %d\n", status)
	ok, advice := aqcCheckAdvice(st)
	fmt.Fprintf(os.Stderr, "\n%s\n", advice)
	if !ok {
		return fmt.Errorf("aiqicha cookie 诊断未通过")
	}
	return nil
}
