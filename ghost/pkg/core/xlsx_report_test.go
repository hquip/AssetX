package core

import (
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func mkTagAsset(title, source string, tags ...string) *models.Asset {
	a := models.NewAsset().WithTitle(title).WithSource(source)
	a.Tags = tags
	return a
}

// TestMobileCategory 验证移动/社交资产分类：覆盖 enscan / app_market_search / zerozone 三类来源。
func TestMobileCategory(t *testing.T) {
	cases := []struct {
		name string
		a    *models.Asset
		want string
	}{
		{"enscan-app", mkTagAsset("[APP] 渤海银行", "aiqicha", "enscan", "aqc", "app", "mobile"), "APP"},
		{"enscan-wechat", mkTagAsset("[Wechat] 渤海银行e管家", "aiqicha", "enscan", "aqc", "wechat"), "公众号"},
		{"enscan-weibo", mkTagAsset("[Weibo] 渤海银行", "tianyancha", "enscan", "tyc", "weibo", "social"), "微博"},
		{"market-appstore", mkTagAsset("[app_store] x", "app_market_search", "app", "market", "app_store"), "APP"},
		{"market-wechat_mp", mkTagAsset("[wechat_mp] x", "app_market_search", "app", "market", "wechat_mp"), "公众号"},
		{"market-alipay_mp", mkTagAsset("[alipay_mp] x", "app_market_search", "app", "market", "alipay_mp"), "小程序"},
		{"miniapp-by-title", mkTagAsset("渤海银行小程序", "x"), "小程序"},
		{"zerozone-app", mkTagAsset("某 APP", "zerozone-app"), "APP"},
		{"icp-not-mobile", mkTagAsset("[ICP] x.com", "aiqicha", "enscan", "aqc", "icp"), ""},
		{"company-not-mobile", mkTagAsset("[Company] x", "aiqicha", "company", "enscan", "aqc"), ""},
	}
	for _, c := range cases {
		if got := mobileCategory(c.a); got != c.want {
			t.Errorf("%s: mobileCategory=%q want %q", c.name, got, c.want)
		}
	}
}

// TestBuildMobileSocialSheets 验证按类型拆成 4 个独立 sheet，且非移动资产不混入。
func TestBuildMobileSocialSheets(t *testing.T) {
	assets := []*models.Asset{
		mkTagAsset("[APP] A", "aiqicha", "enscan", "aqc", "app", "mobile"),
		mkTagAsset("[Wechat] B", "aiqicha", "enscan", "aqc", "wechat"),
		mkTagAsset("渤海小程序C", "app_market_search", "app", "market", "alipay_mp"),
		mkTagAsset("[Weibo] D", "tianyancha", "enscan", "tyc", "weibo", "social"),
		mkTagAsset("[ICP] x.com", "aiqicha", "enscan", "aqc", "icp"), // 不应进任何移动 sheet
	}
	sheets := buildMobileSocialSheets(assets)
	if len(sheets) != 4 {
		t.Fatalf("应生成 4 个 sheet，实际 %d", len(sheets))
	}
	got := map[string]int{}
	for _, s := range sheets {
		got[s.Name] = len(s.Rows)
	}
	for name, want := range map[string]int{"移动APP": 1, "微信公众号": 1, "微信小程序": 1, "微博-社交": 1} {
		if got[name] != want {
			t.Errorf("sheet %q 行数=%d want %d", name, got[name], want)
		}
	}
	// cleanAppName：公众号名称应去掉 [Wechat] 前缀
	for _, s := range sheets {
		if s.Name == "微信公众号" {
			if name, _ := s.Rows[0][0].(string); name != "B" {
				t.Errorf("公众号名称应去前缀为 B，实际 %q", name)
			}
		}
	}
}

// TestMailSystemSheet 验证「邮件系统」识别：邮件端口/产品标题/主机名前缀命中，普通站点不混入。
func TestMailSystemSheet(t *testing.T) {
	mk := func(host, ip string, port int, title string) *models.Asset {
		a := models.NewAsset().WithHost(host).WithIP(ip).WithSource("fofa").WithTitle(title)
		a.Port = port
		return a
	}
	assets := []*models.Asset{
		mk("mail.x.com", "1.1.1.1", 993, ""),            // 邮件端口
		mk("web.x.com", "2.2.2.2", 443, "Coremail邮件系统"), // 产品/标题
		mk("mx1.x.com", "4.4.4.4", 25, ""),              // 主机名前缀 + 端口
		mk("www.x.com", "3.3.3.3", 80, "首页"),            // 非邮件，应排除
	}
	s := buildMailSystemSheet(assets)
	if s == nil {
		t.Fatal("邮件系统 sheet 不应为 nil")
	}
	if len(s.Rows) != 3 {
		t.Fatalf("邮件系统应识别 3 条（mail/Coremail/mx1），普通站点排除，实际 %d", len(s.Rows))
	}
}

// TestSubdomainIPSheets 验证「子域名」「IP资产」拆分：域名进子域名表、IP 进 IP 表、纯 IP 不混入子域名。
func TestSubdomainIPSheets(t *testing.T) {
	assets := []*models.Asset{
		func() *models.Asset {
			a := models.NewAsset().WithHost("a.x.com").WithIP("1.1.1.1").WithSource("crtsh")
			a.Port = 443
			return a
		}(),
		func() *models.Asset {
			a := models.NewAsset().WithHost("b.x.com").WithIP("2.2.2.2").WithSource("fofa")
			a.Port = 80
			return a
		}(),
		func() *models.Asset {
			a := models.NewAsset().WithIP("3.3.3.3").WithSource("shodan")
			a.Port = 22
			return a
		}(), // 纯 IP
	}
	sub := buildSubdomainSheet(assets)
	if sub == nil || len(sub.Rows) != 2 {
		n := 0
		if sub != nil {
			n = len(sub.Rows)
		}
		t.Fatalf("子域名表应有 2 行（a.x.com/b.x.com），实际 %d", n)
	}
	ips := buildIPSheet(assets)
	if ips == nil || len(ips.Rows) != 3 {
		n := 0
		if ips != nil {
			n = len(ips.Rows)
		}
		t.Fatalf("IP资产表应有 3 行（含纯 IP），实际 %d", n)
	}
}

// TestEnterpriseSheets 验证爱企查/天眼查企业资产拆分：企业信息/软著/招投标/企业关系。
func TestEnterpriseSheets(t *testing.T) {
	ent := mkTagAsset("[Company] 渤海银行", "aiqicha", "company", "enscan", "aqc")
	ent.WithRaw("status", "存续").WithRaw("phone", "010-000").WithRaw("credit_code", "91110000X")

	cr := mkTagAsset("[copyright] 某系统V1.0", "aiqicha", "enscan", "aqc", "copyright")
	cr.WithRaw("company", "渤海银行")

	bid := mkTagAsset("[Bidding Supplier] 某科技 - 系统采购", "aiqicha", "enscan", "aqc", "bidding", "supplier", "software_supplier")
	bid.WithOrg("某科技公司").WithRaw("bidding_title", "系统采购").WithRaw("tender", "渤海银行").WithRaw("district", "北京")

	inv := mkTagAsset("[invest] 子公司A", "aiqicha", "enscan", "aqc", "company", "invest")
	inv.WithRaw("company", "渤海银行").WithRaw("related_pid", "123")

	sup := mkTagAsset("[supplier] 供应商B", "aiqicha", "enscan", "aqc", "company", "supplier")
	sup.WithRaw("company", "渤海银行")

	assets := []*models.Asset{ent, cr, bid, inv, sup}

	if s := buildEnterpriseSheet(assets); s == nil || len(s.Rows) != 1 {
		t.Fatalf("企业信息 sheet 应有 1 行")
	} else if s.Rows[0][0] != "渤海银行" {
		t.Errorf("企业名应为 渤海银行，实际 %v", s.Rows[0][0])
	}
	if s := buildCopyrightSheet(assets); s == nil || len(s.Rows) != 1 {
		t.Fatalf("软著 sheet 应有 1 行")
	}
	if s := buildBiddingSheet(assets); s == nil || len(s.Rows) != 1 {
		t.Fatalf("招投标 sheet 应有 1 行")
	} else if s.Rows[0][0] != "某科技公司" {
		t.Errorf("中标方应为 某科技公司，实际 %v", s.Rows[0][0])
	}
	// 企业关系：invest + supplier = 2 行；bidding(带 supplier tag)被排除
	s := buildCompanyRelationSheet(assets)
	if s == nil || len(s.Rows) != 2 {
		n := 0
		if s != nil {
			n = len(s.Rows)
		}
		t.Fatalf("企业关系 sheet 应有 2 行(invest+supplier)，实际 %d", n)
	}
}

// TestEquityColumnsInSheets 验证股权穿透信息进入 XLSX：
// ① 资产明细 sheet(子公司域名落此)带 parent_company/hold_ratio/hold_level 列并有值；
// ② 企业关系 sheet 带控股比例/层级列并有值。
func TestEquityColumnsInSheets(t *testing.T) {
	// 子公司域名(host 型)：穿透采集后带控股标记。
	dom := mkTagAsset("[ICP] suba.com", "aiqicha", "enscan", "aqc", "icp")
	dom.WithDomain("suba.com").WithHost("suba.com").
		WithRaw("parent_company", "母公司").
		WithRaw("hold_ratio", "60%").
		WithRaw("hold_level", "2")
	// 控股关系资产(无 host)：穿透产出的关系。
	rel := mkTagAsset("[holds] 子公司A", "aiqicha", "enscan", "aqc", "company", "holds")
	rel.WithRaw("related_company", "子公司A").
		WithRaw("parent_company", "母公司").
		WithRaw("hold_ratio", "60%").
		WithRaw("hold_level", "2").
		WithRaw("related_pid", "P1")

	// --- 资产明细 sheet ---
	detail := buildDetailSheet([]*models.Asset{dom})
	if idx := indexOf(detail.Headers, "hold_ratio"); idx < 0 {
		t.Fatalf("资产明细缺 hold_ratio 列：%v", detail.Headers)
	} else if got := detail.Rows[0][idx]; got != "60%" {
		t.Errorf("资产明细 hold_ratio=%v want 60%%", got)
	}
	if idx := indexOf(detail.Headers, "parent_company"); idx < 0 || detail.Rows[0][idx] != "母公司" {
		t.Errorf("资产明细 parent_company 未正确带出")
	}

	// --- 企业关系 sheet ---
	s := buildCompanyRelationSheet([]*models.Asset{rel})
	if s == nil || len(s.Rows) != 1 {
		t.Fatalf("企业关系 sheet 应有 1 行")
	}
	ri := indexOf(s.Headers, "控股比例")
	if ri < 0 {
		t.Fatalf("企业关系缺控股比例列：%v", s.Headers)
	}
	if s.Rows[0][ri] != "60%" {
		t.Errorf("企业关系控股比例=%v want 60%%", s.Rows[0][ri])
	}
	// 行元素数须与表头数一致（防列错位）。
	if len(s.Rows[0]) != len(s.Headers) {
		t.Errorf("企业关系行元素 %d != 表头 %d", len(s.Rows[0]), len(s.Headers))
	}
	if len(detail.Rows[0]) != len(detail.Headers) {
		t.Errorf("资产明细行元素 %d != 表头 %d", len(detail.Rows[0]), len(detail.Headers))
	}
}

func indexOf(ss []string, target string) int {
	for i, s := range ss {
		if s == target {
			return i
		}
	}
	return -1
}

func TestBuildWaybackSheetKeepsDigestVersionsAndProvenance(t *testing.T) {
	makeHistorical := func(digest, archivedAt, score string) *models.Asset {
		asset := models.NewAsset().WithURL("https://app.example.test/static/main.js").WithSource("urlscan+wayback")
		asset.PopulateURLIdentity()
		asset.Raw = map[string]string{
			"historical_category":   "javascript",
			"historical_categories": "javascript,api",
			"historical_score":      score,
			"historical_parameters": "id",
			"statuscode":            "200",
			"mimetype":              "application/javascript",
			"digest":                digest,
			"archived_at":           archivedAt,
			"snapshot_raw_url":      "https://web.archive.org/web/20240101010101id_/https://app.example.test/static/main.js",
		}
		return asset
	}
	sheet := buildWaybackSheet([]*models.Asset{
		makeHistorical("digest-a", "2024-01-01T01:01:01Z", "88"),
		makeHistorical("digest-b", "2024-02-02T02:02:02Z", "96"),
		models.NewAsset().WithDomain("cdn.example.test").WithSource("wayback"),
	})
	if sheet == nil || len(sheet.Rows) != 2 {
		t.Fatalf("Wayback sheet=%+v", sheet)
	}
	for _, header := range []string{"高价值类别", "评分", "Digest", "归档时间", "原始快照 URL"} {
		if indexOf(sheet.Headers, header) < 0 {
			t.Fatalf("Wayback sheet missing %q: %v", header, sheet.Headers)
		}
	}
	digestIndex := indexOf(sheet.Headers, "Digest")
	scoreIndex := indexOf(sheet.Headers, "评分")
	snapshotIndex := indexOf(sheet.Headers, "原始快照 URL")
	if sheet.Rows[0][digestIndex] != "digest-b" || sheet.Rows[0][scoreIndex] != "96" || sheet.Rows[0][snapshotIndex] == "" {
		t.Fatalf("Wayback priority/provenance row=%v", sheet.Rows[0])
	}
	for _, row := range sheet.Rows {
		if len(row) != len(sheet.Headers) {
			t.Fatalf("Wayback row columns=%d headers=%d", len(row), len(sheet.Headers))
		}
	}
}
