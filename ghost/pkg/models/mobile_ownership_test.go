package models

import "testing"

func TestMobileOwnershipExactLegalCompanyOnly(t *testing.T) {
	for _, test := range []struct {
		name  string
		match bool
	}{{"测试科技（北京）有限公司", true}, {"测试科技 (北京) 有限公司", true}, {"测试科技（北京）有限公司子公司", false}, {"测试科技（北京）股份有限公司", false}, {"测试科技", false}} {
		a := NewAsset().WithRaw("asset_type", "miniapp").WithRaw("provider_company", test.name)
		a.AnnotateMobileOwnership([]string{"测试科技（北京）有限公司"})
		if (a.Raw["ownership_status"] == "matched") != test.match {
			t.Fatalf("company=%s status=%s", test.name, a.Raw["ownership_status"])
		}
	}
	a := NewAsset().WithOrg("company from deprecated group").WithRaw("asset_type", "app")
	a.AnnotateMobileOwnership([]string{"company from deprecated group"})
	if a.Raw["ownership_status"] != "pending" {
		t.Fatal("deprecated group or app-name match became company proof")
	}
	b := NewAsset().WithRaw("asset_type", "wechat").WithRaw("provider_companies", `["Unrelated","Owned LLC"]`)
	b.AnnotateMobileOwnership([]string{"owned llc"})
	if b.Raw["ownership_status"] != "matched" || b.Org != "Owned LLC" {
		t.Fatal("company array was not checked")
	}
}
