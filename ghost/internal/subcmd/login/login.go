// Package login 提供 `ghost login` 子命令：打开一个可见的 Chrome 窗口，让用户在
// 里面手动登录企业信息站点（爱企查 / 天眼查 / 企查查），登录成功后自动把浏览器
// 会话里的 Cookie 抓出来写回配置文件的 sources.<site>.cookie。
//
// 设计要点：
//   - 账号密码由用户自己在浏览器里输入，程序绝不接收/存储凭据。
//   - 浏览器强制可见（headless=false），因为需要人肉过滑块/短信验证码。
//   - 复刻 browserstealth 的轻量反检测（隐藏 navigator.webdriver 等），规避
//     爱企查这类站点对 F12 / 自动化特征的检测，避免"打开就不行"。
//   - Cookie 就地写回配置文件（yaml.Node），保留原有注释与其它字段不动。
package login

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/spf13/cobra"
)

// site 描述一个可登录的企业信息站点。
type site struct {
	// key 是配置文件里 sources.<key> 的名字，也是命令行 --site 的取值。
	key string
	// loginURL 是打开浏览器后首先导航到的地址。
	loginURL string
	// cookieDomains 决定抓哪些域名下的 Cookie（爱企查登录态在 .baidu.com）。
	cookieDomains []string
	// loginMarkers 是"已登录"的判定：任一 Cookie 名出现即认为登录成功。
	// 留空表示不做自动检测（不确定该站点登录态 Cookie 名时），改为登录完手动按回车抓取。
	loginMarkers []string
	// writeSection/writeKey 决定 Cookie 写回配置的位置：
	//   - "sources": 写 sources.<writeKey>.cookie（大多数源）
	//   - "cookies": 写顶层 cookies.<writeKey>（bdziyi 三变体共用一份登录态）
	// 留空默认 sources / key。
	writeSection string
	writeKey     string
	// cookieAllowPrefixes 是 Cookie 名白名单前缀：非空时只保留名字以任一前缀
	// 开头的 Cookie。用于爱企查——百度全家桶里 BAIDUID 会让 www.aiqicha.com
	// 接口直接 RST 断连，其它埋点(ab_sr/RT…)会触发安全验证页；真正需要的只有
	// BDUSS/STOKEN 等登录态。实测只留白名单即可稳定拿到数据。留空=全保留。
	cookieAllowPrefixes []string
	// desc 用于提示。
	desc string
}

var sites = map[string]site{
	"aiqicha": {
		key:      "aiqicha",
		loginURL: "https://aiqicha.baidu.com/",
		// 爱企查基于百度账号，登录态 Cookie 落在 .baidu.com；同时也抓 aiqicha 自身域。
		cookieDomains: []string{"baidu.com", "aiqicha.baidu.com", "aiqicha.com"},
		loginMarkers:  []string{"BDUSS", "BDUSS_BFESS", "STOKEN"},
		// 只保留登录态 Cookie，剔除 BAIDUID(触发接口 RST)及各类埋点(触发安全验证)。
		cookieAllowPrefixes: []string{"BDUSS", "STOKEN", "PTOKEN", "UBI", "SAVEUSERID", "PSTM", "HOSUPPORT", "PPFUID"},
		desc:                "爱企查（百度账号登录）",
	},
	"tianyancha": {
		key:           "tianyancha",
		loginURL:      "https://www.tianyancha.com/",
		cookieDomains: []string{"tianyancha.com"},
		loginMarkers:  []string{"auth_token", "TYC_USER_INFO"},
		desc:          "天眼查",
	},
	"qichacha": {
		key:           "qichacha",
		loginURL:      "https://www.qcc.com/",
		cookieDomains: []string{"qcc.com", "qichacha.com"},
		loginMarkers:  []string{"QCCSESSID", "acw_tc"},
		desc:          "企查查",
	},
	"bdziyi": {
		key:      "bdziyi",
		loginURL: "https://bdziyi.com/",
		// bdziyi 请求走 bdziyi.com；登录态 Cookie 名未验证，故不设 marker，走回车抓取。
		cookieDomains: []string{"bdziyi.com"},
		loginMarkers:  nil,
		// 三种模式统一读取 sources.bdziyi.cookie，只保存一份登录态。
		writeSection: "sources",
		writeKey:     "bdziyi",
		desc:         "百度站长（bdziyi，三变体共用登录态）",
	},
	"beianx": {
		key:      "beianx",
		loginURL: "https://www.beianx.cn/",
		// beianx.cn 登录态 Cookie 名未验证，不设 marker，走回车抓取。
		cookieDomains: []string{"beianx.cn"},
		loginMarkers:  nil,
		desc:          "备案查（beianx.cn）",
	},
}

// stealthJS is self-contained so the login command can inject it before page
// scripts run and mask common browser-automation signals.
const stealthJS = `(() => {
  const def = (obj, prop, get) => {
    try { Object.defineProperty(obj, prop, { get, configurable: true }); } catch (e) {}
  };
  def(Navigator.prototype, 'webdriver', () => undefined);
  def(navigator, 'languages', () => ['zh-CN', 'zh', 'en']);
  def(navigator, 'plugins', () => [1, 2, 3, 4, 5]);
  def(navigator, 'maxTouchPoints', () => 1);
  try { window.chrome = window.chrome || { runtime: {} }; } catch (e) {}
  try {
    const orig = window.navigator.permissions && window.navigator.permissions.query;
    if (orig) {
      window.navigator.permissions.query = (p) =>
        p && p.name === 'notifications'
          ? Promise.resolve({ state: Notification.permission })
          : orig(p);
    }
  } catch (e) {}
  try {
    const getParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function (p) {
      if (p === 37445) return 'Intel Inc.';
      if (p === 37446) return 'Intel Iris OpenGL Engine';
      return getParameter.call(this, p);
    };
  } catch (e) {}
})();`

// New 返回 cobra 子命令。
func New() *cobra.Command {
	var (
		cfgFile     string
		siteName    string
		chromeBin   string
		userDataDir string
		wait        time.Duration
		printOnly   bool
		check       bool
		proxy       string
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "打开浏览器手动登录企业信息站点并抓取 Cookie 写回配置",
		Long: `打开一个可见的 Chrome 窗口，你在里面手动登录（账号密码只经你手，程序不接收），
登录成功后自动抓取会话 Cookie 并写回配置文件 sources.<site>.cookie。

支持的站点：
  aiqicha    爱企查（百度账号）——自动检测登录态
  tianyancha 天眼查——自动检测登录态，附带回填 sources.tianyancha.auth_token
  qichacha   企查查——自动检测登录态
  bdziyi     百度站长（三种模式共用）——写回 sources.bdziyi.cookie，登录完按回车抓取
  beianx     备案查（beianx.cn）——登录完按回车抓取

示例：
  ghost login --site aiqicha -c config.yaml
  ghost login --site aiqicha --check          # 只诊断现有 Cookie 能否拉数据，不开浏览器
  ghost login --site bdziyi --user-data-dir ./.chrome-bd
  ghost login --site tianyancha --print-only`,
		// 运行时错误（超时/取消/连接失败）不该喷一大段 usage——那是给参数错误看的。
		SilenceUsage: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			// --check：不开浏览器，直接诊断配置里的 aiqicha cookie。
			if check {
				return runCheck(cfgFile, proxy)
			}
			s, ok := sites[strings.ToLower(strings.TrimSpace(siteName))]
			if !ok {
				return fmt.Errorf("未知站点 %q，支持：aiqicha / tianyancha / qichacha / bdziyi / beianx", siteName)
			}
			return runLogin(s, cfgFile, chromeBin, userDataDir, wait, printOnly)
		},
	}

	cmd.Flags().StringVarP(&cfgFile, "config", "c", "config.yaml", "配置文件路径（登录成功后写回此文件）")
	cmd.Flags().StringVar(&siteName, "site", "aiqicha", "登录站点：aiqicha / tianyancha / qichacha / bdziyi / beianx")
	cmd.Flags().StringVar(&chromeBin, "chrome", "", "Chrome/Chromium 可执行文件路径（留空自动查找）")
	cmd.Flags().StringVar(&userDataDir, "user-data-dir", "", "浏览器用户数据目录（持久化，下次免登录；留空用临时目录）")
	cmd.Flags().DurationVar(&wait, "wait", 5*time.Minute, "等待手动登录的最长时间")
	cmd.Flags().BoolVar(&printOnly, "print-only", false, "只打印抓到的 Cookie，不写回配置文件")
	cmd.Flags().BoolVar(&check, "check", false, "只诊断配置里的 aiqicha Cookie 能否拉数据（不开浏览器）")
	cmd.Flags().StringVar(&proxy, "proxy", "", "诊断时用的代理（如 http://127.0.0.1:7890），配合 --check")
	return cmd
}

func runLogin(s site, cfgFile, chromeBin, userDataDir string, wait time.Duration, printOnly bool) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bin, ok := resolveChromeBin(chromeBin)
	if !ok {
		return fmt.Errorf("未找到 Chrome/Chromium，请用 --chrome 指定路径或安装 Chrome")
	}

	l := launcher.New().
		Leakless(false).
		Bin(bin).
		Headless(false). // 必须可见：需要人肉过滑块/验证码
		Set("disable-blink-features", "AutomationControlled").
		Set("disable-infobars").
		Set("no-first-run").
		Set("no-default-browser-check")
	if dir := strings.TrimSpace(userDataDir); dir != "" {
		l = l.UserDataDir(dir)
	}

	controlURL, err := l.Launch()
	if err != nil {
		return fmt.Errorf("启动 Chrome 失败: %w", err)
	}
	defer l.Cleanup()

	browser := rod.New().ControlURL(controlURL).Context(ctx)
	if err := browser.Connect(); err != nil {
		return fmt.Errorf("连接 Chrome 失败: %w", err)
	}
	defer func() { _ = browser.Close() }()

	page, err := browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return fmt.Errorf("打开页面失败: %w", err)
	}
	// 反检测脚本要在页面自身脚本前注入，故先在空白页装好再导航。
	if _, err := (proto.PageAddScriptToEvaluateOnNewDocument{Source: stealthJS}).Call(page); err != nil {
		fmt.Fprintf(os.Stderr, "[!] 注入反检测脚本失败（继续）: %v\n", err)
	}
	if err := page.Navigate(s.loginURL); err != nil {
		return fmt.Errorf("导航到 %s 失败: %w", s.loginURL, err)
	}

	fmt.Fprintf(os.Stderr, "\n=== ghost login：%s ===\n", s.desc)
	fmt.Fprintf(os.Stderr, "浏览器已打开 %s\n", s.loginURL)
	fmt.Fprintf(os.Stderr, "请在弹出的窗口里手动完成登录（账号密码只经你手，本程序不接收）。\n")
	if len(s.loginMarkers) > 0 {
		fmt.Fprintf(os.Stderr, "登录成功后会自动检测并抓取 Cookie；也可登录完直接在此终端按回车立即抓取。\n")
	} else {
		// 未知登录态 Cookie 名的站点：不自动检测，明确要求按回车。
		fmt.Fprintf(os.Stderr, "该站点登录态未知，不做自动检测——请登录完成后在此终端按回车抓取 Cookie。\n")
	}
	fmt.Fprintf(os.Stderr, "最长等待 %s。\n\n", wait)

	// 后台监听回车，允许用户提前结束等待。
	enter := make(chan struct{}, 1)
	go func() {
		r := bufio.NewReader(os.Stdin)
		_, _ = r.ReadString('\n')
		select {
		case enter <- struct{}{}:
		default:
		}
	}()

	deadline := time.Now().Add(wait)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	var detected bool
	for {
		if cookies, ok := loginDetected(browser, s); ok {
			detected = true
			return finish(cookies, s, cfgFile, printOnly)
		}
		select {
		case <-enter:
			fmt.Fprintln(os.Stderr, "[*] 收到回车，立即抓取当前 Cookie…")
			cookies, _ := collectCookies(browser, s)
			if len(cookies) == 0 {
				return fmt.Errorf("当前没抓到 %s 相关 Cookie，可能还没登录成功", s.key)
			}
			// 有登录标志的站点：回车抓取时校验是否真含登录态，避免把未登录的
			// 基础 Cookie（如百度 BAIDUID，没有 BDUSS）当成功写入配置。
			if len(s.loginMarkers) > 0 && !hasLoginMarker(cookies, s) {
				fmt.Fprintf(os.Stderr,
					"[!] 抓到 %d 个 Cookie，但未发现登录标志（%s）——你可能还没登录成功。\n",
					len(cookies), strings.Join(s.loginMarkers, "/"))
				fmt.Fprint(os.Stderr, "    仍要写入这些 Cookie 吗？(y/N): ")
				r := bufio.NewReader(os.Stdin)
				line, _ := r.ReadString('\n')
				if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
					return fmt.Errorf("已取消：未检测到登录态，请登录成功后重试")
				}
			}
			return finish(cookies, s, cfgFile, printOnly)
		case <-ticker.C:
			if time.Now().After(deadline) {
				_ = detected
				return fmt.Errorf("等待登录超时（%s），未检测到登录态；可加大 --wait 重试", wait)
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// loginDetected 判定是否已登录：抓到目标域 Cookie 且含任一登录标志 Cookie。
// 无 loginMarkers 的站点（bdziyi/beianx）永远返回 false，只能靠回车抓取。
func loginDetected(browser *rod.Browser, s site) ([]*proto.NetworkCookie, bool) {
	cookies, err := collectCookies(browser, s)
	if err != nil || len(cookies) == 0 {
		return nil, false
	}
	if hasLoginMarker(cookies, s) {
		return cookies, true
	}
	return nil, false
}

// hasLoginMarker 判断 cookies 里是否含该站点任一登录标志 Cookie。
// 站点无 loginMarkers 时返回 false（无从判断）。
func hasLoginMarker(cookies []*proto.NetworkCookie, s site) bool {
	if len(s.loginMarkers) == 0 {
		return false
	}
	names := map[string]bool{}
	for _, c := range cookies {
		names[c.Name] = true
	}
	for _, m := range s.loginMarkers {
		if names[m] {
			return true
		}
	}
	return false
}

// collectCookies 抓取所有浏览器 Cookie，按站点域名过滤；若设了
// cookieAllowPrefixes，再只保留名字匹配白名单前缀的 Cookie。
func collectCookies(browser *rod.Browser, s site) ([]*proto.NetworkCookie, error) {
	all, err := browser.GetCookies()
	if err != nil {
		return nil, err
	}
	var out []*proto.NetworkCookie
	for _, c := range all {
		d := strings.TrimPrefix(c.Domain, ".")
		matchedDomain := false
		for _, want := range s.cookieDomains {
			if d == want || strings.HasSuffix(d, "."+want) {
				matchedDomain = true
				break
			}
		}
		if !matchedDomain {
			continue
		}
		if !cookieAllowed(c.Name, s) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// cookieAllowed 判断 Cookie 名是否通过白名单：未设白名单则全通过。
func cookieAllowed(name string, s site) bool {
	if len(s.cookieAllowPrefixes) == 0 {
		return true
	}
	for _, p := range s.cookieAllowPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// finish 把 Cookie 拼成请求头字符串，打印摘要并写回配置。
func finish(cookies []*proto.NetworkCookie, s site, cfgFile string, printOnly bool) error {
	cookieStr := cookieHeader(cookies)
	fmt.Fprintf(os.Stderr, "\n[+] 抓到 %d 个 Cookie（%d 字节）\n", len(cookies), len(cookieStr))

	// 天眼查的 auth_token 需要单独回填到 cookies.auth_token 供 capi 使用。
	extra := map[string]string{}
	if s.key == "tianyancha" {
		for _, c := range cookies {
			if c.Name == "auth_token" && c.Value != "" {
				extra["auth_token"] = c.Value
			}
		}
	}

	// 写回位置：sources.<key>，bdziyi 同样只写共享的 sources.bdziyi.cookie。
	section := s.writeSection
	if section == "" {
		section = "sources"
	}
	wkey := s.writeKey
	if wkey == "" {
		wkey = s.key
	}
	dest := fmt.Sprintf("%s.%s.cookie", section, wkey)
	if section == "cookies" {
		dest = fmt.Sprintf("cookies.%s", wkey)
	}

	if printOnly {
		fmt.Println(cookieStr)
		for k, v := range extra {
			fmt.Fprintf(os.Stderr, "[i] 另外抓到 %s=%s（可手动填入 %s.%s.%s）\n", k, mask(v), section, wkey, k)
		}
		return nil
	}

	if err := writeCookieToConfig(cfgFile, section, wkey, cookieStr, extra); err != nil {
		// 写回失败不丢数据：把 Cookie 打到 stdout 让用户手动粘贴。
		fmt.Fprintf(os.Stderr, "[!] 写回配置失败: %v\n下面是抓到的 Cookie，可手动填入 %s：\n", err, dest)
		fmt.Println(cookieStr)
		return err
	}
	fmt.Fprintf(os.Stderr, "[✓] 已写入 %s 的 %s\n", cfgFile, dest)
	for k := range extra {
		fmt.Fprintf(os.Stderr, "[✓] 已写入 %s.%s.%s\n", section, wkey, k)
	}
	return nil
}

// cookieHeader 把 Cookie 列表拼成 "k1=v1; k2=v2" 的请求头格式，名字排序保证稳定。
func cookieHeader(cookies []*proto.NetworkCookie) string {
	// 同名 Cookie 可能跨域重复，保留最后一个（通常是更具体域的）。
	seen := map[string]string{}
	order := []string{}
	for _, c := range cookies {
		if _, ok := seen[c.Name]; !ok {
			order = append(order, c.Name)
		}
		seen[c.Name] = c.Value
	}
	sort.Strings(order)
	parts := make([]string, 0, len(order))
	for _, name := range order {
		parts = append(parts, name+"="+seen[name])
	}
	return strings.Join(parts, "; ")
}

func mask(v string) string {
	if len(v) <= 8 {
		return "****"
	}
	return v[:4] + "…" + v[len(v)-4:]
}
