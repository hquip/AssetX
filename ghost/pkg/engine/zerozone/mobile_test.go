package zerozone

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/tidwall/gjson"
)

func TestMobileUnlimitedScrollAndOfficialFields(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["query_type"] != "app" || body["page"] != nil || body["pagesize"].(float64) != 100 || body["zb_pay"] != float64(0) {
			t.Errorf("incorrect official request: %+v", body)
		}
		if calls == 1 {
			if body["next"].(float64) != 0 {
				t.Error("scroll must start at 0")
			}
			_, _ = w.Write([]byte(`{"code":0,"next":1701,"data":[{"title":"同名","company":"测试公司","type":"微信小程序","msg":{"app_id":"wx111","wechat_id":"gh_111","page_path":"pages/index/index","introduction":"介绍","iconUrl":"https://example.test/icon.png"}},{"title":"同名","company":"测试公司","type":"安卓APK","msg":{"package_name":"com.example.one","app_url":"https://example.test/download.apk"}}]}`))
		} else {
			if body["next"].(float64) != 1701 {
				t.Error("scroll cursor was not preserved")
			}
			_, _ = w.Write([]byte(`{"code":0,"next":null,"data":[{"title":"同名","company":"测试公司","type":"微信小程序","msg":{"app_id":"wx111"}},{"title":"同名","company":"测试公司","type":"微信小程序","msg":{"app_id":"wx222"}},{"title":"同名","type":"微信公众号","msg":{"wechat_fakeid":"ABC==","wechat_id":"demo"}}]}`))
		}
	}))
	defer srv.Close()
	z := NewZeroZone()
	z.baseURL = srv.URL
	z.SetKey("fixture")
	assets, err := z.SearchMobile(context.Background(), "测试公司", "all", engine.WithMaxTotal(0), engine.WithSize(999))
	if err != nil || len(assets) != 4 || calls != 2 {
		t.Fatalf("assets=%d calls=%d error=%v", len(assets), calls, err)
	}
	if assets[0].Raw["appid"] != "wx111" || assets[0].Raw["original_id"] != "gh_111" || assets[0].Raw["description"] != "介绍" || assets[0].Raw["page_path"] != "pages/index/index" {
		t.Fatalf("official fields lost: %+v", assets[0])
	}
	for _, a := range assets {
		if a.Key() == "" {
			t.Error("missing stable identity")
		}
		a.PopulateURLIdentity()
		if a.Host != "" || a.URL != "" {
			t.Error("application has a network identity")
		}
	}
}

func TestMobileFilteringCountsOnlyMatchingAssets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"next":null,"data":[{"title":"app","type":"安卓APK"},{"title":"mini","type":"微信小程序","msg":{"app_id":"wxA"}},{"title":"mini2","type":"微信小程序","msg":{"app_id":"wxB"}}]}`))
	}))
	defer srv.Close()
	z := NewZeroZone()
	z.baseURL = srv.URL
	z.SetKey("fixture")
	assets, err := z.SearchMobile(context.Background(), "fixture", "miniapp", engine.WithMaxTotal(1))
	if err != nil || len(assets) != 1 || assets[0].Raw["appid"] != "wxA" {
		t.Fatalf("bad filter/cap: %+v %v", assets, err)
	}
}

func TestMobilePartialResultsErrorAndCredentialRedaction(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write([]byte(`{"code":0,"next":123,"data":[{"title":"mini","type":"微信小程序","msg":{"app_id":"wx1"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":403,"message":"VIP permission denied fixture-secret"}`))
	}))
	defer srv.Close()
	z := NewZeroZone()
	z.baseURL = srv.URL
	z.SetKey("fixture-secret")
	assets, err := z.SearchMobile(context.Background(), "fixture", "all")
	if len(assets) != 1 || err == nil || strings.Contains(err.Error(), "fixture-secret") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("partial result/error: %d %v", len(assets), err)
	}
}

func TestMobileRepeatedCursorReturnsPartialError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"code":0,"next":123,"data":[{"title":"mini","type":"微信小程序","msg":{"app_id":"wx1"}}]}`))
	}))
	defer srv.Close()
	z := NewZeroZone()
	z.baseURL = srv.URL
	z.SetKey("fixture")
	assets, err := z.SearchMobile(context.Background(), "fixture", "all")
	if err == nil || len(assets) != 1 || calls != 2 {
		t.Fatalf("repeated cursor: %d %v", len(assets), err)
	}
}

func TestMobileIdentitySameNameDifferentIDAndCompany(t *testing.T) {
	a := rowToAsset(gjson.Parse(`{"type":"安卓APK","title":"same","company":"A"}`), "app")
	b := rowToAsset(gjson.Parse(`{"type":"安卓APK","title":"same","company":"B"}`), "app")
	if a.Key() == b.Key() {
		t.Error("unrelated same-name applications collapsed")
	}
	a.WithRaw("appid", "one")
	b.WithRaw("appid", "one")
	b.Title = "renamed"
	if a.Key() != b.Key() {
		t.Error("mutable fields changed ID identity")
	}
	b.WithRaw("appid", "two")
	if a.Key() == b.Key() {
		t.Error("different AppIDs collapsed")
	}
}
