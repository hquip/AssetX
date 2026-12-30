package server

import (
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestStrictFilterURLTarget(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithHost("www.example.com").WithIP("1.2.3.4"),
		models.NewAsset().WithHost("api.example.com"),
		models.NewAsset().WithHost("other.org"),
	}
	// 回归：URL / host:port 目标之前会被整串当域名，导致全部误删。
	for _, target := range []string{
		"https://example.com/login",
		"http://example.com:8443/x?y=1",
		"example.com:443",
		"example.com",
	} {
		out := strictFilter(target, assets)
		if len(out) != 2 {
			t.Errorf("strictFilter(%q): kept %d want 2 (example.com 子域)", target, len(out))
		}
	}
}

func TestStrictFilterURLIPTarget(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithHost("www.example.com").WithIP("1.2.3.4"),
		models.NewAsset().WithHost("api.example.com").WithIP("9.9.9.9"),
	}
	out := strictFilter("http://1.2.3.4/x", assets)
	if len(out) != 1 || out[0].IP != "1.2.3.4" {
		t.Errorf("strictFilter URL-IP: kept %d want 1 (IP 1.2.3.4)", len(out))
	}
}

func TestStrictFilterRejectsExternalCloudEndpoints(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithHost("www.giftatdw.com"),
		models.NewAsset().WithHost("api.giftatdw.com"),
		// 桶名相同，但注册域属于云厂商，不是目标站子域名。
		models.NewAsset().WithHost("giftatdw.oss-eu-west-1.aliyuncs.com").
			WithSource("cloud_bucket").WithTags("cloud", "bucket"),
		models.NewAsset().WithHost("giftatdw-ap-southeast-1.cos.myqcloud.com").
			WithSource("cloud_bucket").WithTags("cloud", "bucket"),
	}
	out := strictFilter("giftatdw.com", assets)
	if len(out) != 2 {
		t.Fatalf("strictFilter should keep only real target hosts, kept %d", len(out))
	}
	for _, a := range out {
		if a.Source == "cloud_bucket" {
			t.Fatalf("external cloud endpoint leaked into strict results: %s", a.Host)
		}
	}
}

func TestStrictFilterTargetsPreservesMultiTargetOrder(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithHost("api.one.example.com"),
		models.NewAsset().WithHost("giftatdw.oss-eu-west-1.aliyuncs.com"),
		models.NewAsset().WithHost("www.two.example.com"),
	}
	out := strictFilterTargets([]string{"one.example.com", "two.example.com"}, assets)
	if len(out) != 2 || out[0].Host != "api.one.example.com" || out[1].Host != "www.two.example.com" {
		t.Fatalf("strictFilterTargets returned %+v, want both target domains in source order", out)
	}
}

func TestSessionStrictEnabled(t *testing.T) {
	if !sessionStrictEnabled(`{"strict":true}`) {
		t.Fatal("sessionStrictEnabled should read strict=true")
	}
	if sessionStrictEnabled(`{"strict":false}`) || sessionStrictEnabled(`{"strict":"true"}`) || sessionStrictEnabled("") {
		t.Fatal("sessionStrictEnabled should only accept persisted boolean true")
	}
}

// P0-1：handleSearch 返回前对 runner 的跨源 union 做保序去重。
// 这里验证它依赖的 dedupPreserveAssets：同一 host:web 的重复资产折叠成一条，保序。
func TestDedupPreserveAssets(t *testing.T) {
	in := []*models.Asset{
		models.NewAsset().WithHost("www.example.com").WithPort(443),
		models.NewAsset().WithHost("www.example.com").WithPort(443), // 重复
		models.NewAsset().WithHost("api.example.com").WithPort(443),
		nil,
	}
	out := dedupPreserveAssets(in)
	if len(out) != 2 {
		t.Fatalf("dedupPreserveAssets: got %d want 2", len(out))
	}
	if out[0].Host != "www.example.com" || out[1].Host != "api.example.com" {
		t.Errorf("order not preserved: %q, %q", out[0].Host, out[1].Host)
	}
}

func TestIsIPLiteral(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"1.2.3.4", true},
		{"255.255.255.255", true},
		{"2001:db8::1", true},
		{"::1", true},
		// 回归：旧实现把这些误判为 IP。
		{"1.2.3.999", false},
		{"a:b", false},
		{"1.2.3", false},
		{"example.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := isIPLiteral(c.in); got != c.want {
			t.Errorf("isIPLiteral(%q)=%v want %v", c.in, got, c.want)
		}
	}
}

func TestNormalizeStrictTarget(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://example.com/x", "example.com"},
		{"http://example.com:8443/x?y=1", "example.com"},
		{"example.com:443", "example.com"},
		{"example.com", "example.com"},
		{"1.2.3.4", "1.2.3.4"},
		{"http://1.2.3.4:80/", "1.2.3.4"},
	}
	for _, c := range cases {
		if got := normalizeStrictTarget(c.in); got != c.want {
			t.Errorf("normalizeStrictTarget(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

// 回归：公司/备案号 bootstrap 二级增强按根域名收口。
// whois_reverse / 反查同 IP 因共享基础设施带回的无关域名(影视站/医院等)
// 应被剔除，只保留属于已发现根域名(或其子域)的资产；多 root 取并集、保序。
func TestFilterAssetsToRoots(t *testing.T) {
	roots := []string{"mi.com", "xiaomi.com"}
	assets := []*models.Asset{
		models.NewAsset().WithHost("www.mi.com"),      // 属于 root，保留
		models.NewAsset().WithHost("api.xiaomi.com"),  // 属于另一 root，保留
		models.NewAsset().WithHost("www.mayigz.com"),  // 反查噪声(影视站)，剔除
		models.NewAsset().WithHost("www.hospital.cn"), // 反查噪声(医院)，剔除
		models.NewAsset().WithDomain("mi.com"),        // root 自身，保留
	}
	out := filterAssetsToRoots(roots, assets)
	if len(out) != 3 {
		t.Fatalf("filterAssetsToRoots: kept %d want 3", len(out))
	}
	// 保序：mi 子域 → xiaomi 子域 → mi.com 根
	if out[0].Host != "www.mi.com" || out[1].Host != "api.xiaomi.com" || out[2].Domain != "mi.com" {
		t.Errorf("order/content wrong: %q, %q, %q", out[0].Host, out[1].Host, out[2].Domain)
	}
	// roots 为空时原样返回，不误删。
	if got := filterAssetsToRoots(nil, assets); len(got) != len(assets) {
		t.Errorf("empty roots: kept %d want %d (原样返回)", len(got), len(assets))
	}
}

func TestFilterBootstrapAssetsToRoots(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithHost("api.example.com"),
		models.NewAsset().WithHost("unrelated.example.net"),
		models.NewAsset().WithTitle("子公司关系").WithSource("aiqicha").WithTags("holds"),
	}
	company := filterBootstrapAssetsToRoots([]string{"example.com"}, assets, true)
	if len(company) != 2 || company[0].Host != "api.example.com" || company[1].Title != "子公司关系" {
		t.Fatalf("company bootstrap widened or dropped scoped records: %+v", company)
	}
	ipc := filterBootstrapAssetsToRoots([]string{"example.com"}, assets, false)
	if len(ipc) != 1 || ipc[0].Host != "api.example.com" {
		t.Fatalf("ICP bootstrap kept out-of-scope/unscoped records: %+v", ipc)
	}
	if got := filterBootstrapAssetsToRoots(nil, assets, false); len(got) != 0 {
		t.Fatalf("ICP bootstrap with no discovered root kept %d records", len(got))
	}
	if got := filterBootstrapAssetsToRoots(nil, assets, true); len(got) != 1 || got[0].Title != "子公司关系" {
		t.Fatalf("company bootstrap with no discovered root kept wrong records: %+v", got)
	}
}

func TestRootsFromAssetsIncludesURL(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithURL("https://api.example.co.uk:8443/login"),
	}
	roots := rootsFromAssets(assets)
	if len(roots) != 1 || roots[0] != "example.co.uk" {
		t.Fatalf("rootsFromAssets(URL)=%v want [example.co.uk]", roots)
	}
}
