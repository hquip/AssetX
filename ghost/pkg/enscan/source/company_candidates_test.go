package enscansource

import (
	"testing"

	"github.com/tidwall/gjson"
)

// parseSeed 把一个 JSON 数组串解析成 []gjson.Result，模拟 AdvanceFilter 的候选返回。
func parseSeed(t *testing.T, raw string) []gjson.Result {
	t.Helper()
	r := gjson.Parse(raw)
	if !r.IsArray() {
		t.Fatalf("seed 不是数组: %s", raw)
	}
	return r.Array()
}

func TestIsAliveStatus(t *testing.T) {
	cases := []struct {
		status string
		alive  bool
	}{
		{"", true},          // 空状态按存续处理，避免误杀
		{"存续", true},
		{"在业", true},
		{"存续（在营、开业、在册）", true},
		{"注销", false},
		{"已注销", false},
		{"吊销", false},
		{"吊销，未注销", false},
		{"清算", false},
		{"停业", false},
	}
	for _, c := range cases {
		if got := isAliveStatus(c.status); got != c.alive {
			t.Errorf("isAliveStatus(%q)=%v，期望 %v", c.status, got, c.alive)
		}
	}
}

func TestStripHighlight(t *testing.T) {
	if got := stripHighlight("⌈小米⌋科技有限责任公司"); got != "小米科技有限责任公司" {
		t.Errorf("stripHighlight 未清除高亮标记: %q", got)
	}
	if got := stripHighlight("  小米通讯  "); got != "小米通讯" {
		t.Errorf("stripHighlight 未去空白: %q", got)
	}
}

func TestFilterAliveSeed(t *testing.T) {
	seed := parseSeed(t, `[
		{"name":"小米科技有限责任公司","openStatus":"存续"},
		{"name":"某地小米食品加工厂","openStatus":"注销"},
		{"name":"小米通讯技术有限公司","regStatus":"在业"},
		{"name":"小米清算测试","status":"清算中"},
		{"name":"无状态公司"}
	]`)
	got := filterAliveSeed(seed)
	if len(got) != 3 {
		t.Fatalf("filterAliveSeed 应保留 3 家（含无状态），实际 %d", len(got))
	}
	// 确认注销/清算被剔除
	for _, item := range got {
		name := firstString(item, "name")
		if name == "某地小米食品加工厂" || name == "小米清算测试" {
			t.Errorf("注销/清算公司未被过滤: %s", name)
		}
	}
	// 确认未覆写入参底层数组
	if firstString(seed[1], "name") != "某地小米食品加工厂" {
		t.Errorf("filterAliveSeed 覆写了入参 seed")
	}
}

func TestFilterExactNameSeed(t *testing.T) {
	seed := parseSeed(t, `[
		{"name":"小米科技有限责任公司"},
		{"name":"小米通讯技术有限公司"},
		{"name":"小米之家商业有限公司"}
	]`)

	// 精确命中：只保留全称相等那一家
	got := filterExactNameSeed(seed, "小米科技有限责任公司")
	if len(got) != 1 || firstString(got[0], "name") != "小米科技有限责任公司" {
		t.Fatalf("精确匹配应只中 1 家，实际 %d", len(got))
	}

	// 带高亮标记也能匹配（AdvanceFilter 会给命中词包 ⌈⌋）
	seedHL := parseSeed(t, `[{"name":"⌈小米科技⌋有限责任公司"}]`)
	if got := filterExactNameSeed(seedHL, "小米科技有限责任公司"); len(got) != 1 {
		t.Errorf("高亮标记应被忽略后精确匹配，实际 %d", len(got))
	}

	// 仅关键词无精确命中：返回 nil，交回模糊/max_companies 逻辑
	if got := filterExactNameSeed(seed, "小米"); got != nil {
		t.Errorf("无精确命中应返回 nil，实际 %d 条", len(got))
	}

	// 空 target：返回 nil
	if got := filterExactNameSeed(seed, "   "); got != nil {
		t.Errorf("空 target 应返回 nil")
	}
}
