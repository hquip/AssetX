package aiqicha

import (
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"github.com/hquip/agent_ai/pkg/enscan/common"
	"github.com/hquip/agent_ai/pkg/enscan/common/gologger"
)

func getENMap() map[string]*common.EnsGo {
	ensInfoMap := make(map[string]*common.EnsGo)
	ensInfoMap = map[string]*common.EnsGo{
		"enterprise_info": {
			Name:    "企业信息",
			Api:     "detail/basicAllDataAjax",
			Field:   []string{"entName", "legalPerson", "openStatus", "telephone", "email", "regCapital", "startDate", "regAddr", "scope", "taxNo", "pid"},
			KeyWord: []string{"企业名称", "法人代表", "经营状态", "电话", "邮箱", "注册资本", "成立日期", "注册地址", "经营范围", "统一社会信用代码", "PID"},
		},
		"icp": {
			Name:    "ICP备案",
			Api:     "detail/icpinfoAjax",
			Field:   []string{"siteName", "homeSite", "domain", "icpNo", ""},
			KeyWord: []string{"网站名称", "网址", "域名", "网站备案/许可证号", "公司名称"},
		},
		"app": {
			Name:    "APP",
			Api:     "c/appinfoAjax",
			Field:   []string{"name", "classify", "", "", "logoBrief", "logo", "", "", ""},
			KeyWord: []string{"名称", "分类", "当前版本", "更新时间", "简介", "logo", "Bundle ID", "链接", "market"},
		},
		"weibo": {
			Name:    "微博",
			Api:     "c/microblogAjax",
			Field:   []string{"nickname", "weiboLink", "brief", "logo"},
			KeyWord: []string{"微博昵称", "链接", "简介", "LOGO"},
		},
		"wechat": {
			Name:    "微信公众号",
			Api:     "c/wechatoaAjax",
			Field:   []string{"wechatName", "wechatId", "wechatIntruduction", "qrcode", "wechatLogo"},
			KeyWord: []string{"名称", "ID", "描述", "二维码", "LOGO"},
		},
		"job": {
			Name:    "招聘信息",
			Api:     "c/enterprisejobAjax",
			Field:   []string{"jobTitle", "education", "location", "publishDate", "desc"},
			KeyWord: []string{"招聘职位", "学历要求", "工作地点", "发布日期", "招聘描述"},
		},
		"copyright": {
			Name:    "软件著作权",
			Api:     "cs/copyrightAjax",
			Field:   []string{"softwareName", "shortName", "softwareType", "PubType", ""},
			KeyWord: []string{"软件名称", "软件简介", "分类", "登记号", "权利取得方式"},
		},
		"bidding": {
			Name:    "招投标",
			Api:     "c/tenderbiddingAjax",
			Field:   []string{"publishDate", "title", "district", "tender", "winner", "dataId"},
			KeyWord: []string{"发布日期", "标题", "地域", "招标公司", "中标公司", "数据ID"},
		},
		"stockchart": {
			Name:    "股权穿透图",
			Api:     "stockchart/stockchartAjax",
			Field:   []string{"entName", "regRate", "regCapital", "pid"},
			KeyWord: []string{"企业名称", "持股比例", "注册资本", "PID"},
		},
		"supplier": {
			Name:    "供应商",
			Api:     "c/supplierAjax",
			Field:   []string{"supplier", "", "", "cooperationDate", "source", "", "supplierId"},
			KeyWord: []string{"名称", "金额占比", "金额", "报告期/公开时间", "数据来源", "关联关系", "PID"},
		},
		"invest": {
			Name:    "投资信息",
			Api:     "detail/investajax",
			Field:   []string{"entName", "legalPerson", "openStatus", "regRate", "pid"},
			KeyWord: []string{"企业名称", "法人", "状态", "投资比例", "PID"},
		},
		"holds": {
			Name:    "控股企业",
			Api:     "detail/holdsAjax",
			Field:   []string{"entName", "", "", "proportion", "", "pid"},
			KeyWord: []string{"企业名称", "法人", "状态", "投资比例", "持股层级", "PID"},
		},
		"branch": {
			Name:    "分支信息",
			Api:     "detail/branchajax",
			Field:   []string{"entName", "legalPerson", "openStatus", "pid"},
			KeyWord: []string{"企业名称", "法人", "状态", "PID"},
		},
		"partner": {
			Name:    "股东信息",
			Api:     "detail/sharesAjax",
			Field:   []string{"name", "subRate", "subMoney", "pid"},
			KeyWord: []string{"股东名称", "持股比例", "认缴出资金额", "PID"},
		},
	}
	for k := range ensInfoMap {
		ensInfoMap[k].KeyWord = append(ensInfoMap[k].KeyWord, "数据关联  ")
		ensInfoMap[k].Field = append(ensInfoMap[k].Field, "ref")
	}
	return ensInfoMap

}

func (h *AQC) req(rawURL string) string {
	return h.reqWithRetry(rawURL, 0)
}

func (h *AQC) reqWithRetry(rawURL string, attempt int) string {
	userAgent := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	if h.Options != nil && h.Options.GetENConfig() != nil && h.Options.GetENConfig().UserAgent != "" {
		userAgent = h.Options.GetENConfig().UserAgent
	}
	referer := aqcReferer(rawURL)
	timestamp := aqcTimestamp()
	c := common.NewClient(map[string]string{
		"User-Agent":       userAgent,
		"Accept":           "application/json, text/plain, */*",
		"Accept-Language":  "zh-CN,zh;q=0.9,en;q=0.8",
		"Cookie":           stripHarmfulAQCCookies(h.Options.GetCookie("aqc")),
		"Referer":          referer,
		"Origin":           aqcOrigin(rawURL),
		"X-Requested-With": "XMLHttpRequest",
		"Zx-Open-Url":      referer,
		"Api-Version":      "0",
		"Auth-Type":        "PAAS",
		"Client-Version":   "0",
		"Env":              "WEB",
		"X-SourceId":       aqcSourceID(rawURL, timestamp),
		"X-Timestamp":      timestamp,
		"aqc_ssr":          aqcSSR(userAgent),
	}, h.Options)
	resp, err := c.Get(rawURL)

	if err != nil {
		gologger.Error().Msgf("【AQC】请求发生错误， %s 5秒后重试\n%s\n", rawURL, err)
		if attempt >= 2 {
			return ""
		}
		time.Sleep(5 * time.Second)
		return h.reqWithRetry(rawURL, attempt+1)
	}
	if resp.IsSuccessState() {
		if strings.Contains(resp.String(), "百度安全验证") {
			gologger.Error().Msgf("【AQC】需要安全验证，请打开浏览器进行验证后操作，10秒后重试！ %s \n", "https://aiqicha.baidu.com/")
			gologger.Debug().Msgf("URL:%s\n\n%s", rawURL, resp.String())
			if attempt >= 2 {
				return ""
			}
			time.Sleep(10 * time.Second)
			return h.reqWithRetry(rawURL, attempt+1)
		}
		return resp.String()
	} else if resp.StatusCode == 403 {
		gologger.Error().Msgf("【AQC】ip被禁止访问网站，请更换ip\n")
	} else if resp.StatusCode == 401 {
		gologger.Error().Msgf("【AQC】Cookie有问题或过期，请重新获取\n")
	} else if resp.StatusCode == 302 {
		// 302 常见跳向百度图形验证码(wappass.baidu.com/.../captcha)——这不是
		// Cookie 过期，而是该 IP+账号被风控要求过验证码。误报成"更新Cookie"会
		// 误导排查。区分提示：含 captcha/wappass 关键字则明确是验证码风控。
		loc := resp.GetHeader("Location")
		if strings.Contains(loc, "captcha") || strings.Contains(loc, "wappass") {
			gologger.Error().Msgf("【AQC】触发百度图形验证码(非 Cookie 失效)。办法：①换 IP(--proxy 或换网络) ②浏览器打开 https://aiqicha.baidu.com/ 手动搜一次过掉验证码后重试 ③降低频率(--proxy 或配置 delay)\n")
		} else {
			gologger.Error().Msgf("【AQC】需要更新Cookie(302 跳转 %s)\n", loc)
		}
	} else if resp.StatusCode == 404 {
		gologger.Error().Msgf("【AQC】请求错误 404 %s \n", rawURL)
	} else {
		gologger.Error().Msgf("【AQC】未知错误 %d\n", resp.StatusCode)
	}
	return ""
}

func aqcTimestamp() string {
	return fmt.Sprintf("%d", time.Now().Truncate(time.Minute).Unix())
}

func aqcSourceID(rawURL, timestamp string) string {
	path := aqcRequestPath(rawURL)
	sum := md5.Sum([]byte(path + "oiujvk987ppodcda8723f41b75k990i" + timestamp))
	return fmt.Sprintf("%x", sum)
}

func aqcSSR(userAgent string) string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%dcal110%s", time.Now().UnixMilli(), userAgent)))
}

func aqcRequestPath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return rawURL
	}
	return u.Path
}

// stripHarmfulAQCCookies 剔除会破坏 www.aiqicha.com 接口的百度全家桶 Cookie。
// 实测：BAIDUID/BAIDUID_BFESS 会让接口直接 RST 断连（EOF）；真正需要的只有
// BDUSS/STOKEN 等登录态。这里做防御性剔除，兼容用户手动粘贴的完整 Cookie 串。
func stripHarmfulAQCCookies(cookie string) string {
	if cookie == "" {
		return cookie
	}
	// 前缀命中即剔除（BAIDUID 同时覆盖 BAIDUID_BFESS）。
	harmful := []string{"BAIDUID"}
	parts := strings.Split(cookie, ";")
	kept := parts[:0]
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		drop := false
		for _, h := range harmful {
			if strings.HasPrefix(name, h) {
				drop = true
				break
			}
		}
		if !drop {
			kept = append(kept, p)
		}
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.Join(kept, ";"), " "))
}

func aqcReferer(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "https://www.aiqicha.com/m/"
	}
	if strings.Contains(u.Host, "aiqicha.baidu.com") {
		return "https://aiqicha.baidu.com/"
	}
	if u.Query().Get("pid") != "" {
		return "https://www.aiqicha.com/m/detail?pid=" + u.Query().Get("pid")
	}
	if strings.Contains(u.Path, "advanceFilterAjax") {
		return "https://www.aiqicha.com/m/s"
	}
	return "https://www.aiqicha.com/m/"
}

func aqcOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "https://www.aiqicha.com"
	}
	return u.Scheme + "://" + u.Host
}

// pageParseJson 提取页面中的JSON字段
func pageParseJson(content string) (gjson.Result, error) {
	tag1 := "window.pageData ="
	tag2 := "window.isSpider ="
	//tag2 := "/* eslint-enable */</script><script data-app"
	idx1 := strings.Index(content, tag1)
	idx2 := strings.Index(content, tag2)
	if idx2 > idx1 {
		str := content[idx1+len(tag1) : idx2]
		str = strings.Replace(str, "\n", "", -1)
		str = strings.Replace(str, " ", "", -1)
		str = str[:len(str)-1]
		return gjson.Get(string(str), "result"), nil
	} else {
		gologger.Error().Msgf("【AQC】无法解析页面数据，请开启Debug检查")
		gologger.Debug().Msgf("【AQC】页面返回数据\n————\n%s————\n", content)
	}
	return gjson.Result{}, fmt.Errorf("无法解析页面数据")
}

func transformNumber(input string, t int64) string {
	transformedStr := ""
	codes := make([]map[rune]rune, 3)
	codes[1] = map[rune]rune{
		'0': '0',
		'1': '1',
		'2': '2',
		'3': '3',
		'4': '5',
		'5': '4',
		'6': '7',
		'7': '6',
		'8': '9',
		'9': '8',
	}
	codes[2] = map[rune]rune{
		'0': '0',
		'1': '1',
		'2': '2',
		'3': '3',
		'4': '6',
		'5': '8',
		'6': '9',
		'7': '4',
		'8': '5',
		'9': '7',
	}
	for _, digitRune := range input {
		transformedStr += string(codes[t][digitRune])
	}
	return transformedStr
}

// decodeListPids 对分页返回的 list item 的 pid 施加与 AdvanceFilter 相同的 ddw 解码。
// 背景：爱企查对搜索接口的 pid 做数字混淆(ddw=1/2)，需还原成真实 pid 才能用于后续详情查询。
// holds/invest 等接口若同样返回混淆 pid，穿透递归(用子公司 pid 查下一层)会查错/查空——
// 故在此以 ddw 为条件统一还原。ddw 缺失或为 0 时不改动，对无混淆的响应零副作用。
func decodeListPids(list []gjson.Result, ddw int64) []gjson.Result {
	if ddw != 1 && ddw != 2 {
		return list
	}
	changed := 0
	for i, v := range list {
		p := v.Get("pid").String()
		if p == "" {
			continue
		}
		decoded := transformNumber(p, ddw)
		if decoded == p {
			continue
		}
		s, err := sjson.Set(v.Raw, "pid", decoded)
		if err != nil {
			continue
		}
		list[i] = gjson.Parse(s)
		changed++
	}
	// 可观测性：这是基于推断的加固（上游仅在搜索接口解码，holds 从不解码）。
	// 若此日志在 holds/invest 分页时触发，说明该接口的 pid 确实被 ddw 编码、
	// 我们的解码是对的；若从不触发，则 ddw 对这些接口无效、本函数是无害空操作。
	// 真机跑一次即可据此确认，无需再靠猜测。
	if changed > 0 {
		gologger.Debug().Msgf("【AQC】decodeListPids: ddw=%d 解码了 %d 个分页 pid", ddw, changed)
	}
	return list
}

var enMapping = map[string]string{
	"webRecord":     "icp",
	"appinfo":       "app",
	"wechatoa":      "wechat",
	"enterprisejob": "job",
	"microblog":     "weibo",
	"hold":          "holds",
	"shareholders":  "partner",
}
