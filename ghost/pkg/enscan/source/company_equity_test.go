package enscansource

import "testing"

func TestNormalizeRatio(t *testing.T) {
	cases := map[string]string{
		"50":       "50%",
		"50%":      "50%",
		"50.00":    "50.00%",
		"100.0%":   "100.0%",
		"":         "",
		"实际控制":     "实际控制",  // 非数字原样保留
		"  33.3  ": "33.3%", // 去空格后补百分号
	}
	for in, want := range cases {
		if got := normalizeRatio(in); got != want {
			t.Errorf("normalizeRatio(%q)=%q want %q", in, got, want)
		}
	}
}

func TestRatioToFloat(t *testing.T) {
	cases := map[string]float64{
		"50%":   50,
		"50":    50,
		"33.3%": 33.3,
		"":      -1, // 空 → 未知
		"实际控制":  -1, // 非数字 → 未知
	}
	for in, want := range cases {
		if got := ratioToFloat(in); got != want {
			t.Errorf("ratioToFloat(%q)=%v want %v", in, got, want)
		}
	}
}

// newTestSource 构造一个带指定配置的 CompanySource（不触网）。
func newTestSource(cfg map[string]any) *CompanySource {
	s := newCompanySource("aiqicha", "aqc")
	_ = s.SetConfig(cfg)
	return s
}

func TestEquityConfigDefaultsAndClamp(t *testing.T) {
	// 默认值
	def := newTestSource(nil)
	if def.equityDepth() != 2 {
		t.Errorf("default equityDepth=%d want 2", def.equityDepth())
	}
	if def.equityMinRatio() != 50 {
		t.Errorf("default equityMinRatio=%v want 50", def.equityMinRatio())
	}
	if !def.equityCollect() {
		t.Errorf("default equityCollect=false want true")
	}
	if def.maxSubsidiaries() != 20 {
		t.Errorf("default maxSubsidiaries=%d want 20", def.maxSubsidiaries())
	}

	// 钳制：depth 上限 5，下限 1
	if newTestSource(map[string]any{"equity_depth": 99}).equityDepth() != 5 {
		t.Errorf("equity_depth=99 should clamp to 5")
	}
	if newTestSource(map[string]any{"equity_depth": 0}).equityDepth() != 1 {
		t.Errorf("equity_depth=0 should clamp to 1")
	}
	// 钳制：ratio 0~100
	if newTestSource(map[string]any{"equity_min_ratio": 150}).equityMinRatio() != 100 {
		t.Errorf("equity_min_ratio=150 should clamp to 100")
	}
	if newTestSource(map[string]any{"equity_min_ratio": -5}).equityMinRatio() != 0 {
		t.Errorf("equity_min_ratio=-5 should clamp to 0")
	}
	// equity_collect 显式关闭
	if newTestSource(map[string]any{"equity_collect": false}).equityCollect() {
		t.Errorf("equity_collect=false should be false")
	}
	// max_subsidiaries 非法回退默认
	if newTestSource(map[string]any{"max_subsidiaries": -1}).maxSubsidiaries() != 20 {
		t.Errorf("max_subsidiaries=-1 should fall back to 20")
	}
	// 字符串形式配置
	if newTestSource(map[string]any{"equity_min_ratio": "66.6"}).equityMinRatio() != 66.6 {
		t.Errorf("string equity_min_ratio parse failed")
	}
}
