package zerozone

import (
	"testing"

	"github.com/tidwall/gjson"
)

// TestRowToAssetApk 验证 0.zone 移动端应用按 type 字段正确打 tag（供报告按类型拆 sheet）。
func TestRowToAssetApk(t *testing.T) {
	cases := []struct {
		json    string
		wantTag string
	}{
		{`{"title":"渤海银行e管家","type":"微信公众号","group":"渤海银行"}`, "公众号"},
		{`{"title":"渤海小程序","type":"微信小程序","group":"渤海银行"}`, "小程序"},
		{`{"title":"渤海银行","type":"iOS","group":"渤海银行"}`, "ios"},
		{`{"title":"渤海银行","type":"安卓APK","group":"渤海银行"}`, "apk"},
	}
	for _, c := range cases {
		a := rowToAsset(gjson.Parse(c.json), "apk")
		if a == nil {
			t.Fatalf("nil asset for %s", c.json)
		}
		found := false
		for _, tag := range a.Tags {
			if tag == c.wantTag {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: 应含 tag %q，实际 tags=%v", c.json, c.wantTag, a.Tags)
		}
		if a.Source != "zerozone-apk" {
			t.Errorf("%s: source 应为 zerozone-apk，实际 %s", c.json, a.Source)
		}
		if a.Org != "渤海银行" {
			t.Errorf("%s: org 应为 渤海银行，实际 %s", c.json, a.Org)
		}
	}
}

// TestParseSimpleDSLUnchanged 回归：parseSimpleDSL 行为不变（site/domain）。
func TestParseSimpleDSLUnchanged(t *testing.T) {
	if qt, _ := parseSimpleDSL(`domain:"qq.com"`); qt != "domain" {
		t.Errorf("domain 查询应为 domain，实际 %s", qt)
	}
	if qt, _ := parseSimpleDSL(`渤海银行`); qt != "site" {
		t.Errorf("公司名应为 site，实际 %s", qt)
	}
}

// TestRowToAssetApkMsg 验证 msg 子对象详情提取：小程序 appid/原始id/首页路径、APK 下载链接。
func TestRowToAssetApkMsg(t *testing.T) {
	mp := rowToAsset(gjson.Parse(`{"title":"渤金管家","type":"微信小程序","group":"渤海银行股份有限公司","msg":{"appid":"wxeceb2c588cc1b2cd","original_id":"gh_a11a67b3e7e1","page_path":"pages/index/index"}}`), "apk")
	if mp == nil {
		t.Fatal("nil asset")
	}
	if mp.Raw["appid"] != "wxeceb2c588cc1b2cd" {
		t.Errorf("appid 应提取，实际 %q", mp.Raw["appid"])
	}
	if mp.Raw["original_id"] != "gh_a11a67b3e7e1" {
		t.Errorf("original_id 应提取，实际 %q", mp.Raw["original_id"])
	}
	if mp.Raw["page_path"] != "pages/index/index" {
		t.Errorf("page_path 应提取，实际 %q", mp.Raw["page_path"])
	}
	apk := rowToAsset(gjson.Parse(`{"title":"渤海信用卡","type":"安卓APK","group":"渤海银行","msg":{"app_url":"https://www.pgyer.com/gvYM"}}`), "apk")
	if apk == nil {
		t.Fatal("nil asset")
	}
	if apk.URL != "" || apk.Raw["app_url"] != "https://www.pgyer.com/gvYM" {
		t.Errorf("下载地址仅保留为提供方元数据，不应成为资产 URL：%+v", apk)
	}
}
