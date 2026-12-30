package login

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

// 写回已存在的 cookie 字段：值更新，其它字段与注释保留。
func TestWriteCookieToConfig_UpdateExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	orig := `sources:
  # 爱企查配置注释
  aiqicha:
    cookie: ""
    max_pages: 3
  tianyancha:
    cookie: "keep-me"
`
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeCookieToConfig(path, "sources", "aiqicha", "BDUSS=abc; STOKEN=xyz", nil); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	out, _ := os.ReadFile(path)
	s := string(out)
	if !strings.Contains(s, "BDUSS=abc; STOKEN=xyz") {
		t.Errorf("新 cookie 未写入:\n%s", s)
	}
	if !strings.Contains(s, "max_pages: 3") {
		t.Errorf("同级字段 max_pages 丢失:\n%s", s)
	}
	if !strings.Contains(s, "爱企查配置注释") {
		t.Errorf("注释丢失:\n%s", s)
	}
	if !strings.Contains(s, "keep-me") {
		t.Errorf("其它站点 cookie 被动了:\n%s", s)
	}
}

// sources 下没有该站点时应创建。
func TestWriteCookieToConfig_CreateSite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	orig := "sources:\n  fofa:\n    key: k\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeCookieToConfig(path, "sources", "aiqicha", "BDUSS=new", nil); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	out, _ := os.ReadFile(path)
	s := string(out)
	if !strings.Contains(s, "aiqicha:") || !strings.Contains(s, "BDUSS=new") {
		t.Errorf("未创建 aiqicha 段:\n%s", s)
	}
	if !strings.Contains(s, "fofa:") {
		t.Errorf("原有 fofa 段丢失:\n%s", s)
	}
}

// 文件不存在时新建最小结构。
func TestWriteCookieToConfig_NewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.yaml")
	if err := writeCookieToConfig(path, "sources", "aiqicha", "BDUSS=fresh", nil); err != nil {
		t.Fatalf("新建失败: %v", err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("新文件未生成: %v", err)
	}
	if !strings.Contains(string(out), "BDUSS=fresh") {
		t.Errorf("新文件内容缺 cookie:\n%s", out)
	}
}

// extra 字段（天眼查 auth_token）也应写入同级。
func TestWriteCookieToConfig_Extra(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := writeCookieToConfig(path, "sources", "tianyancha", "auth_token=tok; other=1",
		map[string]string{"auth_token": "tok"}); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	out, _ := os.ReadFile(path)
	s := string(out)
	if !strings.Contains(s, "auth_token:") || !strings.Contains(s, "tok") {
		t.Errorf("extra auth_token 未写入:\n%s", s)
	}
}

// bdziyi 走顶层 cookies.bdziyi（三变体共用），不是 sources.bdziyi.cookie。
func TestWriteCookieToConfig_CookiesSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	orig := "sources:\n  bdziyi_fofa:\n    cookie: \"\"\n"
	if err := os.WriteFile(path, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeCookieToConfig(path, "cookies", "bdziyi", "SESS=bd123", nil); err != nil {
		t.Fatalf("写回失败: %v", err)
	}
	out, _ := os.ReadFile(path)
	s := string(out)
	if !strings.Contains(s, "cookies:") || !strings.Contains(s, "bdziyi:") || !strings.Contains(s, "SESS=bd123") {
		t.Errorf("未写入顶层 cookies.bdziyi:\n%s", s)
	}
	if !strings.Contains(s, "bdziyi_fofa:") {
		t.Errorf("原有 sources 段丢失:\n%s", s)
	}
}

func TestHasLoginMarker(t *testing.T) {
	aqc := sites["aiqicha"]
	// 只有 BAIDUID（未登录基础 cookie），没有 BDUSS/STOKEN → 未登录。
	notLoggedIn := []*proto.NetworkCookie{
		{Name: "BAIDUID", Value: "x"},
		{Name: "BAIDUID_BFESS", Value: "y"},
	}
	if hasLoginMarker(notLoggedIn, aqc) {
		t.Error("只有 BAIDUID 不应判定为已登录")
	}
	// 含 BDUSS → 已登录。
	loggedIn := append(notLoggedIn, &proto.NetworkCookie{Name: "BDUSS", Value: "z"})
	if !hasLoginMarker(loggedIn, aqc) {
		t.Error("含 BDUSS 应判定为已登录")
	}
	// 无 marker 的站点（bdziyi）永远返回 false。
	if hasLoginMarker(loggedIn, sites["bdziyi"]) {
		t.Error("无 loginMarkers 的站点应返回 false")
	}
}

func TestCookieHeader_SortedDedup(t *testing.T) {
	cookies := []*proto.NetworkCookie{
		{Name: "b", Value: "2"},
		{Name: "a", Value: "1"},
		{Name: "b", Value: "2b"}, // 同名取最后一个
	}
	got := cookieHeader(cookies)
	want := "a=1; b=2b"
	if got != want {
		t.Errorf("cookieHeader = %q, want %q", got, want)
	}
}

func TestCollectCookies_DomainFilter(t *testing.T) {
	s := sites["aiqicha"]
	all := []*proto.NetworkCookie{
		{Name: "BDUSS", Value: "x", Domain: ".baidu.com"},
		{Name: "keep", Value: "y", Domain: "aiqicha.com"},
		{Name: "drop", Value: "z", Domain: "example.com"},
	}
	// collectCookies 走 browser，这里单独测过滤规则：复刻其域名匹配。
	matched := 0
	for _, c := range all {
		d := strings.TrimPrefix(c.Domain, ".")
		for _, want := range s.cookieDomains {
			if d == want || strings.HasSuffix(d, "."+want) {
				matched++
				break
			}
		}
	}
	if matched != 2 {
		t.Errorf("域名过滤命中 %d，期望 2（BDUSS + keep，排除 example.com）", matched)
	}
}

// 爱企查白名单：保留登录态、剔除 BAIDUID(触发 RST)和埋点(触发验证)。
func TestCookieAllowed_AiqichaWhitelist(t *testing.T) {
	s := sites["aiqicha"]
	keep := []string{"BDUSS", "BDUSS_BFESS", "STOKEN", "STOKEN_BFESS", "PTOKEN", "UBI", "SAVEUSERID", "PSTM"}
	for _, n := range keep {
		if !cookieAllowed(n, s) {
			t.Errorf("%s 应被保留（登录态）", n)
		}
	}
	drop := []string{"BAIDUID", "BAIDUID_BFESS", "ab_sr", "RT", "H_WISE_SIDS", "Hm_lvt_x", "log_first_time"}
	for _, n := range drop {
		if cookieAllowed(n, s) {
			t.Errorf("%s 应被剔除（BAIDUID 触发 RST / 埋点触发验证）", n)
		}
	}
	// 无白名单的站点全部通过。
	if !cookieAllowed("anything", sites["beianx"]) {
		t.Error("无 cookieAllowPrefixes 的站点应全部保留")
	}
}
