package enscansource

import (
	"testing"

	"github.com/tidwall/gjson"
)

// newTycSource 构造一个 tyc 源（不触网），用于验证天眼查特有字段名映射。
func newTycSource() *CompanySource {
	return newCompanySource("tianyancha", "tyc")
}

// TestCompanyRelationAsset_TycFields 锁定天眼查 holds 接口字段名映射：
// name→related_company、cid→related_pid、percent→hold_ratio。
// 背景：既有穿透测试全用爱企查的 entName/pid/proportion；tyc 用 name/cid/percent，
// 若映射错，穿透递归拿不到 related_pid（无法查下一层）或拿不到 hold_ratio（比例过滤失效）。
func TestCompanyRelationAsset_TycFields(t *testing.T) {
	s := newTycSource()
	// 模拟 tyc companyholding 一条 list item（字段名取自上游 bean.go 的 Field 定义）。
	item := gjson.Parse(`{"name":"控股子公司甲","cid":"209370307","percent":"51%"}`)
	a := s.companyRelationAsset("母公司", "P0", "holds", item)

	if got := a.Raw["related_company"]; got != "控股子公司甲" {
		t.Errorf("related_company=%q want 控股子公司甲", got)
	}
	if got := a.Raw["related_pid"]; got != "209370307" {
		t.Errorf("related_pid(cid)=%q want 209370307", got)
	}
	if got := a.Raw["hold_ratio"]; got != "51%" {
		t.Errorf("hold_ratio(percent)=%q want 51%%", got)
	}
}

// TestCompanyRelationAsset_TycPercentInteger 验证 percent 为整数字符串（无百分号）时
// 也能被 normalizeRatio 补号、被 ratioToFloat 正确解析成百分比量级，
// 从而不会被默认 min_ratio=50 误过滤。这是穿透功能最致命的隐患点（格式误判→子公司全空）。
func TestCompanyRelationAsset_TycPercentInteger(t *testing.T) {
	s := newTycSource()
	item := gjson.Parse(`{"name":"子公司","cid":"C1","percent":"100"}`)
	a := s.companyRelationAsset("母公司", "P0", "holds", item)

	// 归一化后应带百分号。
	if got := a.Raw["hold_ratio"]; got != "100%" {
		t.Fatalf("hold_ratio=%q want 100%%", got)
	}
	// 解析回浮点应为 100（而非 1.0 之类被缩小 100 倍的错误值），> 默认阈值 50，保留。
	if got := ratioToFloat(a.Raw["hold_ratio"]); got != 100 {
		t.Fatalf("ratioToFloat=%v want 100（若得到 1 说明格式被误判，控股子公司会被全部滤掉）", got)
	}
}

// TestCompanyRelationAsset_AiqichaProportion 对照锁定爱企查字段：entName/pid/proportion。
func TestCompanyRelationAsset_AiqichaProportion(t *testing.T) {
	s := newTestSource(nil) // aiqicha/aqc
	item := gjson.Parse(`{"entName":"子公司乙","pid":"P9","proportion":"60"}`)
	a := s.companyRelationAsset("母公司", "P0", "holds", item)

	if got := a.Raw["related_company"]; got != "子公司乙" {
		t.Errorf("related_company=%q want 子公司乙", got)
	}
	if got := a.Raw["related_pid"]; got != "P9" {
		t.Errorf("related_pid(pid)=%q want P9", got)
	}
	if got := a.Raw["hold_ratio"]; got != "60%" {
		t.Errorf("hold_ratio(proportion)=%q want 60%%", got)
	}
}
