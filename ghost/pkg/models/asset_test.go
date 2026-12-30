package models

import "testing"

// TestToDict_EquityFields 验证股权穿透字段(存于 Raw)被 ToDict 带出，空值被删除。
func TestToDict_EquityFields(t *testing.T) {
	a := Asset{
		Domain: "suba.com",
		Host:   "suba.com",
		Source: "aiqicha",
		Raw: map[string]string{
			"hold_ratio":     "60%",
			"hold_level":     "2",
			"parent_company": "母公司",
			// related_company / equity_sources 故意留空，验证空值不输出
		},
	}
	d := a.ToDict()
	if d["hold_ratio"] != "60%" {
		t.Errorf("hold_ratio=%v want 60%%", d["hold_ratio"])
	}
	if d["hold_level"] != "2" {
		t.Errorf("hold_level=%v want 2", d["hold_level"])
	}
	if d["parent_company"] != "母公司" {
		t.Errorf("parent_company=%v want 母公司", d["parent_company"])
	}
	if _, ok := d["related_company"]; ok {
		t.Errorf("空 related_company 不应出现在 ToDict")
	}
	if _, ok := d["equity_sources"]; ok {
		t.Errorf("空 equity_sources 不应出现在 ToDict")
	}
}

// TestToDict_NoEquityForPlainAsset 普通资产不带控股字段。
func TestToDict_NoEquityForPlainAsset(t *testing.T) {
	a := Asset{Host: "example.com", Port: 443, Source: "fofa"}
	d := a.ToDict()
	for _, k := range []string{"hold_ratio", "hold_level", "parent_company", "related_company", "equity_sources"} {
		if _, ok := d[k]; ok {
			t.Errorf("普通资产不应含控股字段 %q", k)
		}
	}
}

// TestAssetKey_EquityFallback 验证股权穿透产出的控股关系资产（无 host/ip/url/asn）
// 能通过控股语义兜底得到稳定非空 Key，避免切去重策略时被 DroppedNoKey 整体丢弃。
func TestAssetKey_EquityFallback(t *testing.T) {
	cases := []struct {
		name string
		a    Asset
		want string
	}{
		{
			name: "holds 关系带 related_company",
			a: Asset{
				Source: "aiqicha",
				Raw:    map[string]string{"field": "holds", "related_company": "某某子公司"},
			},
			want: "equity:aiqicha:holds:某某子公司",
		},
		{
			name: "hold_ratio 非空即兜底",
			a: Asset{
				Source: "tianyancha",
				Title:  "孙公司A",
				Raw:    map[string]string{"hold_ratio": "60%"},
			},
			want: "equity:tianyancha::孙公司a",
		},
		{
			name: "invest 关系回退到 Title",
			a: Asset{
				Source: "AIQICHA",
				Title:  "投资单位B",
				Raw:    map[string]string{"field": "invest"},
			},
			want: "equity:aiqicha:invest:投资单位b",
		},
		{
			name: "branch 分支机构",
			a: Asset{
				Source: "aiqicha",
				Raw:    map[string]string{"field": "branch", "related_company": "华东分公司"},
			},
			want: "equity:aiqicha:branch:华东分公司",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.a.Key(); got != c.want {
				t.Errorf("Key() = %q, want %q", got, c.want)
			}
		})
	}
}

// TestAssetKey_EquityNoName 控股语义但既无 related_company 也无 Title 时不应误造 Key。
func TestAssetKey_EquityNoName(t *testing.T) {
	a := Asset{
		Source: "aiqicha",
		Raw:    map[string]string{"field": "holds"},
	}
	if got := a.Key(); got != "" {
		t.Errorf("Key() = %q, want empty", got)
	}
}

// TestAssetKey_NormalUnaffected 普通资产的 Key 逻辑不受控股兜底影响。
func TestAssetKey_NormalUnaffected(t *testing.T) {
	cases := []struct {
		name string
		a    Asset
		want string
	}{
		{
			name: "host+port",
			a:    Asset{Host: "Example.COM", Port: 8081},
			want: "example.com:8081",
		},
		{
			name: "web 折叠 443",
			a:    Asset{Host: "example.com", Port: 443, Protocol: "https"},
			want: "example.com:web",
		},
		{
			name: "ip+port",
			a:    Asset{IP: "1.2.3.4", Port: 22},
			want: "1.2.3.4:22",
		},
		{
			name: "asn 兜底",
			a:    Asset{ASN: "AS4134"},
			want: "asn:as4134",
		},
		{
			name: "无任何可定位字段返回空",
			a:    Asset{Title: "只有标题", Source: "fofa"},
			want: "",
		},
		{
			name: "有 host 时控股 Raw 不劫持 Key",
			a: Asset{
				Host:   "sub.example.com",
				Source: "aiqicha",
				Raw:    map[string]string{"field": "holds", "related_company": "子公司"},
			},
			want: "sub.example.com",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.a.Key(); got != c.want {
				t.Errorf("Key() = %q, want %q", got, c.want)
			}
		})
	}
}
