package company_structure_api

import (
	"testing"

	"github.com/tidwall/gjson"
	"github.com/hquip/agent_ai/pkg/models"
)

// 验证控股/投资/分支关系被正确解析成带 equity 语义的资产（此前被静默丢弃）。
func TestParseResponse_EquityRelations(t *testing.T) {
	s := NewCompanyStructureAPI()
	// 模拟 MCP 后端在请求 holds/invest 时返回的响应（_info 后缀契约）。
	raw := `{
		"enterprise_info": [{"name":"母公司","pid":"P0","website":"parent.com"}],
		"holds_info": [
			{"entName":"控股子公司甲","pid":"P1","proportion":"60"},
			{"name":"控股子公司乙","cid":"C2","percent":"51%"}
		],
		"invest_info": [{"entName":"参股公司丙","pid":"P3","regRate":"20"}]
	}`
	assets := s.parseResponse("母公司", gjson.Parse(raw))

	var holdsA, holdsB, invC *models.Asset
	_ = invC
	byName := map[string]*models.Asset{}
	for _, a := range assets {
		if n := a.Raw["related_company"]; n != "" {
			byName[n] = a
		}
	}
	holdsA = byName["控股子公司甲"]
	holdsB = byName["控股子公司乙"]
	invC = byName["参股公司丙"]

	if holdsA == nil || holdsB == nil || invC == nil {
		t.Fatalf("控股/投资关系应被解析出来，实际 byName=%v", byName)
	}
	// aqc 风格：proportion 60 → 补 % 成 60%
	if holdsA.Raw["hold_ratio"] != "60%" {
		t.Errorf("holdsA hold_ratio=%q want 60%%", holdsA.Raw["hold_ratio"])
	}
	if holdsA.Raw["related_pid"] != "P1" {
		t.Errorf("holdsA related_pid=%q want P1", holdsA.Raw["related_pid"])
	}
	// tyc 风格：cid → related_pid，percent 已带 %
	if holdsB.Raw["related_pid"] != "C2" {
		t.Errorf("holdsB related_pid(cid)=%q want C2", holdsB.Raw["related_pid"])
	}
	if holdsB.Raw["hold_ratio"] != "51%" {
		t.Errorf("holdsB hold_ratio=%q want 51%%", holdsB.Raw["hold_ratio"])
	}
	// field 标签正确（holds vs invest）
	if holdsA.Raw["field"] != "holds" {
		t.Errorf("holdsA field=%q want holds", holdsA.Raw["field"])
	}
	if invC.Raw["field"] != "invest" {
		t.Errorf("invC field=%q want invest", invC.Raw["field"])
	}
	if invC.Raw["hold_ratio"] != "20%" {
		t.Errorf("invC hold_ratio(regRate)=%q want 20%%", invC.Raw["hold_ratio"])
	}
}

// 无控股数据时不产出关系资产（避免误报）。
func TestParseResponse_NoEquityWhenAbsent(t *testing.T) {
	s := NewCompanyStructureAPI()
	raw := `{"enterprise_info":[{"name":"某公司","pid":"P0"}],"icp_info":[{"domain":"a.com","icp":"京ICP备1号"}]}`
	assets := s.parseResponse("某公司", gjson.Parse(raw))
	for _, a := range assets {
		if a.Raw["field"] == "holds" || a.Raw["field"] == "invest" || a.Raw["field"] == "branch" {
			t.Errorf("无控股数据不应产出关系资产，却得到 %q", a.Raw["field"])
		}
	}
}

// 别名去重：holds_info 命中后不再用裸 holds 键重复计入。
func TestParseResponse_NoDoubleCountAcrossAliases(t *testing.T) {
	s := NewCompanyStructureAPI()
	// 同时提供 holds_info 与 holds（后端不会这样，但防御别名重复计数）
	raw := `{"holds_info":[{"entName":"子甲","pid":"P1","proportion":"60"}],"holds":[{"entName":"子甲","pid":"P1","proportion":"60"}]}`
	assets := s.parseResponse("母", gjson.Parse(raw))
	cnt := 0
	for _, a := range assets {
		if a.Raw["related_company"] == "子甲" {
			cnt++
		}
	}
	if cnt != 1 {
		t.Errorf("别名 holds_info/holds 命中其一即止，应只 1 条，实际 %d", cnt)
	}
}
