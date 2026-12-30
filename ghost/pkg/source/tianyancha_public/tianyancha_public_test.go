package tianyancha_public

import "testing"

func TestClassifyRelation(t *testing.T) {
	const target = "小米科技有限责任公司"
	cases := []struct {
		name string
		c    companyResult
		want relationKind
	}{
		{"主公司精确匹配", companyResult{Name: "小米科技有限责任公司"}, relationPrimary},
		{"isBranch标记的分公司", companyResult{Name: "小米科技有限责任公司郑州分公司", IsBranch: true}, relationBranch},
		{"名称后缀分公司", companyResult{Name: "小米科技有限责任公司成都分公司"}, relationBranch},
		{"orgType含分公司", companyResult{Name: "某公司XX办事处", OrgType: "有限责任公司分公司"}, relationBranch},
		{"名称匹配的关联企业", companyResult{Name: "广东小米科技有限责任公司"}, relationRelated},
		{"关联企业-工会", companyResult{Name: "小米科技有限责任公司工会委员会"}, relationRelated},
		{"不同名关联", companyResult{Name: "天星数科科技有限公司"}, relationRelated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyRelation(tc.c, target); got != tc.want {
				t.Errorf("classifyRelation(%q) = %v, want %v", tc.c.Name, got, tc.want)
			}
		})
	}
}

func TestMapBool(t *testing.T) {
	cases := []struct {
		name string
		m    map[string]any
		want bool
	}{
		{"bool true", map[string]any{"isBranch": true}, true},
		{"bool false", map[string]any{"isBranch": false}, false},
		{"float 1", map[string]any{"isBranch": float64(1)}, true},
		{"float 0", map[string]any{"isBranch": float64(0)}, false},
		{"string 1", map[string]any{"isBranch": "1"}, true},
		{"string true", map[string]any{"isBranch": "true"}, true},
		{"string 0", map[string]any{"isBranch": "0"}, false},
		{"缺失", map[string]any{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mapBool(tc.m, "isBranch"); got != tc.want {
				t.Errorf("mapBool = %v, want %v", got, tc.want)
			}
		})
	}
}

// companyFromMap 应正确提取 isBranch 并在 classifyRelation 里生效。
func TestCompanyFromMap_ExtractsBranch(t *testing.T) {
	m := map[string]any{
		"name":            "小米科技有限责任公司武汉分公司",
		"graphId":         "123",
		"legalPersonName": "王三",
		"regStatus":       "存续",
		"isBranch":        float64(1),
	}
	c, ok := companyFromMap(m, "小米科技有限责任公司")
	if !ok {
		t.Fatal("companyFromMap 应成功")
	}
	if !c.IsBranch {
		t.Error("应提取到 IsBranch=true")
	}
	if got := classifyRelation(c, "小米科技有限责任公司"); got != relationBranch {
		t.Errorf("分公司应判定为 branch，得到 %v", got)
	}
}
