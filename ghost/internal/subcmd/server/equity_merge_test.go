package server

import (
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

// eqAsset 构造一条控股关系资产(无 host)。
func eqAsset(source, company, ratio string, tag string) *models.Asset {
	a := models.NewAsset().
		WithSource(source).
		WithTitle("[holds] "+company).
		WithTags("company", tag).
		WithRaw("related_company", company).
		WithRaw("field", "holds")
	if ratio != "" {
		a.WithRaw("hold_ratio", ratio)
	}
	return a
}

func TestMergeEquityAssets_CrossSourceDedup(t *testing.T) {
	assets := []*models.Asset{
		eqAsset("aiqicha", "子公司甲", "60%", "holds"),
		eqAsset("tianyancha", "子公司甲", "55%", "holds"), // 同一子公司，两源比例不同
		eqAsset("aiqicha", "子公司乙", "80%", "holds"),    // 仅 aiqicha 命中
	}
	out := mergeEquityAssets(assets)
	if len(out) != 2 {
		t.Fatalf("合并后应剩 2 条(甲合并、乙独立)，实际 %d", len(out))
	}
	// 找到"子公司甲"
	var jia *models.Asset
	for _, a := range out {
		if a.Raw["related_company"] == "子公司甲" {
			jia = a
		}
	}
	if jia == nil {
		t.Fatal("未找到合并后的子公司甲")
	}
	if jia.Raw["equity_sources"] != "aiqicha,tianyancha" {
		t.Errorf("equity_sources=%q want aiqicha,tianyancha", jia.Raw["equity_sources"])
	}
	if jia.Raw["ratio_aiqicha"] != "60%" || jia.Raw["ratio_tianyancha"] != "55%" {
		t.Errorf("各源比例未分别记录: aqc=%q tyc=%q", jia.Raw["ratio_aiqicha"], jia.Raw["ratio_tianyancha"])
	}
	if jia.Raw["hold_ratio"] != "60%" { // 展示取较大值
		t.Errorf("hold_ratio=%q want 60%%(取最大)", jia.Raw["hold_ratio"])
	}
	hasMulti := false
	for _, tg := range jia.Tags {
		if tg == "multi_source" {
			hasMulti = true
		}
	}
	if !hasMulti {
		t.Error("双源命中应打 multi_source 标签")
	}
}

func TestMergeEquityAssets_NameNormalization(t *testing.T) {
	// 全角括号 vs 半角、含空格 —— 应归为同一子公司
	assets := []*models.Asset{
		eqAsset("aiqicha", "某某科技（北京）有限公司", "51%", "holds"),
		eqAsset("tianyancha", "某某科技(北京)有限公司 ", "51%", "holds"),
	}
	out := mergeEquityAssets(assets)
	if len(out) != 1 {
		t.Fatalf("括号/空格差异应归并为 1 条，实际 %d", len(out))
	}
}

func TestMergeEquityAssets_PassThroughNonEquity(t *testing.T) {
	// 带 host 的资产(子公司 ICP 域名 / 普通主机)不参与合并，原样透传
	host := models.NewAsset().WithHost("sub.example.com").WithDomain("example.com").
		WithSource("aiqicha").WithTags("icp", "holds").WithRaw("hold_ratio", "60%")
	rel := eqAsset("aiqicha", "子公司甲", "60%", "holds")
	out := mergeEquityAssets([]*models.Asset{host, rel})
	if len(out) != 2 {
		t.Fatalf("带 host 的资产应原样保留，期望 2 条，实际 %d", len(out))
	}
	// host 资产必须仍在(未被当成控股关系合并掉)
	found := false
	for _, a := range out {
		if a.Host == "sub.example.com" {
			found = true
		}
	}
	if !found {
		t.Error("带 host 的 ICP 资产被误合并/丢弃")
	}
}

func TestMergeEquityAssets_Empty(t *testing.T) {
	if got := mergeEquityAssets(nil); got != nil {
		t.Errorf("nil 输入应返回 nil，实际 %v", got)
	}
}

// 字段回填：代表资产(首个命中源)缺 hold_level/parent_company，
// 同名的另一源带这些信息 → 合并后应回填，不静默丢失。
func TestMergeEquityAssets_BackfillMissingFields(t *testing.T) {
	// 首源(aiqicha)只有比例，无层级/母公司；次源(tianyancha)带层级/母公司。
	first := eqAsset("aiqicha", "子公司甲", "60%", "holds")
	second := eqAsset("tianyancha", "子公司甲", "55%", "holds")
	second.WithRaw("hold_level", "3").WithRaw("parent_company", "中间控股公司").WithRaw("related_pid", "TYC123")

	out := mergeEquityAssets([]*models.Asset{first, second})
	if len(out) != 1 {
		t.Fatalf("同名应合并为 1 条，实际 %d", len(out))
	}
	rep := out[0]
	if rep.Raw["hold_level"] != "3" {
		t.Errorf("hold_level 应从次源回填为 3，实际 %q", rep.Raw["hold_level"])
	}
	if rep.Raw["parent_company"] != "中间控股公司" {
		t.Errorf("parent_company 应回填，实际 %q", rep.Raw["parent_company"])
	}
	if rep.Raw["related_pid"] != "TYC123" {
		t.Errorf("related_pid 应回填，实际 %q", rep.Raw["related_pid"])
	}
}

// 回填不覆盖：代表资产已有非空值时，不被另一源覆盖。
func TestMergeEquityAssets_BackfillNoOverwrite(t *testing.T) {
	first := eqAsset("aiqicha", "子公司甲", "60%", "holds")
	first.WithRaw("hold_level", "2").WithRaw("parent_company", "母公司A")
	second := eqAsset("tianyancha", "子公司甲", "55%", "holds")
	second.WithRaw("hold_level", "3").WithRaw("parent_company", "母公司B")

	out := mergeEquityAssets([]*models.Asset{first, second})
	if len(out) != 1 {
		t.Fatalf("同名应合并为 1 条，实际 %d", len(out))
	}
	rep := out[0]
	// 代表资产(首源)已有值，应保留自身，不被次源覆盖。
	if rep.Raw["hold_level"] != "2" {
		t.Errorf("代表资产 hold_level 应保留自身 2，实际被改成 %q", rep.Raw["hold_level"])
	}
	if rep.Raw["parent_company"] != "母公司A" {
		t.Errorf("代表资产 parent_company 应保留自身，实际 %q", rep.Raw["parent_company"])
	}
}
