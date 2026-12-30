package hunter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockHunterBody 模拟 Hunter openApi/search 的成功响应。
// 关键：data.arr[] 为扁平结构——
//   - 网页标题在 web_title（不是 web.title）
//   - 国家/城市在顶层 country/city（不是 location.country_cn）
//   - 主机名在 domain（无 host 字段）
//   - 中间件在 component[].name
//
// 同一 IP:port 下有两个不同 domain 的虚拟主机记录，用于验证不塌缩。
const mockHunterBody = `{
  "code": 200,
  "message": "success",
  "data": {
    "total": 2,
    "arr": [
      {
        "ip": "1.2.3.4",
        "port": 443,
        "protocol": "https",
        "domain": "a.example.com",
        "web_title": "Site A",
        "country": "中国",
        "city": "北京",
        "component": [{"name": "nginx"}]
      },
      {
        "ip": "1.2.3.4",
        "port": 443,
        "protocol": "https",
        "domain": "b.example.com",
        "web_title": "Site B",
        "country": "中国",
        "city": "上海",
        "component": [{"name": "nginx"}]
      }
    ]
  }
}`

// TestFetchPageFieldMapping 锁死 hunter.go 的字段路径与去重行为。
// 曾经写成 web.title / web.server / location.country_cn / item.host，
// 导致标题、server、国家城市恒空，且 Host 恒空 → Key() 退化为 ip:port，
// 同一 ip:port 的多个虚拟主机被塌缩成一条。
func TestFetchPageFieldMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(mockHunterBody))
	}))
	defer srv.Close()

	h := NewHunter()
	h.buildClient()
	h.baseURL = srv.URL

	res := h.fetchPage(context.Background(), "domain=\"example.com\"", 1, 100, "dummy-key")
	if res.Err != nil {
		t.Fatalf("fetchPage 返回错误: %v", res.Err)
	}
	if !res.HasTotal || res.Total != 2 {
		t.Fatalf("total 应为 2，实际 HasTotal=%v Total=%d", res.HasTotal, res.Total)
	}
	if len(res.Assets) != 2 {
		t.Fatalf("应解析出 2 条资产，实际 %d", len(res.Assets))
	}

	a0 := res.Assets[0]
	if a0.Host != "a.example.com" {
		t.Errorf("第一条 Host 应为 a.example.com（取 domain），实际 %q", a0.Host)
	}
	if a0.Raw["title"] != "Site A" {
		t.Errorf("第一条 title 应为 Site A（web_title），实际 Raw[title]=%q", a0.Raw["title"])
	}
	if a0.Raw["country"] != "中国" {
		t.Errorf("第一条 country 应为 中国（顶层 country），实际 %q", a0.Raw["country"])
	}
	if a0.Raw["server"] != "nginx" {
		t.Errorf("第一条 server 应为 nginx（component.0.name），实际 %q", a0.Raw["server"])
	}
	if a0.Port != 443 {
		t.Errorf("第一条 Port 应为 443，实际 %d", a0.Port)
	}

	a1 := res.Assets[1]
	if a1.Host != "b.example.com" {
		t.Errorf("第二条 Host 应为 b.example.com，实际 %q", a1.Host)
	}

	// 关键回归：同 ip:port 不同 domain 的两条虚拟主机，Key 必须不同
	// （曾因 Host 恒空导致 Key 退化为 ip:port 而塌缩成一条）。
	if a0.Key() == a1.Key() {
		t.Errorf("同 ip:port 不同 domain 的两条资产 Key 不应相同：a0.Key=%q a1.Key=%q", a0.Key(), a1.Key())
	}
}
