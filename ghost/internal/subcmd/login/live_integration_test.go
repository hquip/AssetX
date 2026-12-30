//go:build browser_integration

// 真机集成测试：需要本机安装 Chrome + 外网。默认不跑，用
//
//	go test -tags browser_integration ./internal/subcmd/login/ -run TestLive -v
//
// 单独触发。它验证除"人肉登录"外的整条机器链路：起浏览器、注入反检测、
// 导航到 aiqicha、抓 cookie、域名过滤、写回配置。不涉及任何账号凭据。
package login

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

func TestLive_StealthAndCookieCapture(t *testing.T) {
	bin, ok := resolveChromeBin("")
	if !ok {
		t.Skip("未找到 Chrome，跳过")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	l := launcher.New().Leakless(false).Bin(bin).
		Headless(true).
		Set("disable-blink-features", "AutomationControlled").
		Set("no-sandbox").Set("disable-gpu")
	controlURL, err := l.Launch()
	if err != nil {
		t.Fatalf("启动 Chrome: %v", err)
	}
	defer l.Cleanup()

	browser := rod.New().ControlURL(controlURL).Context(ctx)
	if err := browser.Connect(); err != nil {
		t.Fatalf("连接: %v", err)
	}
	defer func() { _ = browser.Close() }()

	page, err := browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		t.Fatalf("开页: %v", err)
	}
	if _, err := (proto.PageAddScriptToEvaluateOnNewDocument{Source: stealthJS}).Call(page); err != nil {
		t.Fatalf("注入 stealth: %v", err)
	}

	s := sites["aiqicha"]
	if err := page.Navigate(s.loginURL); err != nil {
		t.Fatalf("导航: %v", err)
	}
	_ = page.WaitLoad()

	// 1) 反检测：navigator.webdriver 应为 undefined。
	res, err := page.Eval(`() => String(navigator.webdriver)`)
	if err != nil {
		t.Fatalf("eval webdriver: %v", err)
	}
	if got := res.Value.String(); got != "undefined" {
		t.Errorf("navigator.webdriver = %q，反检测未生效（期望 undefined）", got)
	} else {
		t.Logf("[✓] navigator.webdriver 已隐藏")
	}

	// 2) 抓 cookie（未登录也会有基础 cookie），验证域名过滤不炸。
	cookies, err := collectCookies(browser, s)
	if err != nil {
		t.Fatalf("抓 cookie: %v", err)
	}
	t.Logf("[i] 未登录状态抓到 %d 个 aiqicha/baidu 域 cookie", len(cookies))

	// 3) 拼头 + 写回配置的端到端。
	header := cookieHeader(cookies)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := writeCookieToConfig(cfg, "sources", "aiqicha", header, nil); err != nil {
		t.Fatalf("写回: %v", err)
	}
	out, _ := os.ReadFile(cfg)
	if !strings.Contains(string(out), "aiqicha:") {
		t.Errorf("写回内容异常:\n%s", out)
	}
	t.Logf("[✓] 端到端链路通：起浏览器→反检测→导航 aiqicha→抓 cookie→写回配置")
	t.Logf("[!] 唯一未覆盖：人肉登录那步（需真实账号，本测试不涉及）")
}
