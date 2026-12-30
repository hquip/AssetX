package quake

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockQuakeBody 模拟 Quake v3 quake_service 的成功响应：
//   - port 在顶层 item.port
//   - 标题在 service.http.title
//   - service.name 是服务类型（http），不是主机名
//   - 主机名在顶层 domain
const mockQuakeBody = `{
  "code": 0,
  "message": "Successful.",
  "data": [
    {
      "ip": "1.2.3.4",
      "port": 8443,
      "domain": "web.example.com",
      "service": {"name": "http", "http": {"title": "Example Login"}},
      "location": {"country_cn": "中国", "province_cn": "北京"}
    },
    {
      "ip": "1.2.3.4",
      "port": 22,
      "domain": "",
      "service": {"name": "ssh"},
      "location": {"country_cn": "中国", "province_cn": "北京"}
    }
  ],
  "meta": {"pagination": {"total": 2}}
}`

// TestFetchPageFieldMapping 锁死 quake.go 的字段路径：
// port→item.port、title→service.http.title、host→domain(缺失回退 ip)。
// 这三处曾经写成 service.port / service.title / service.name，
// 导致 Port 恒 0、标题恒空、Host 被填成服务类型，进而去重塌缩。
func TestFetchPageFieldMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(mockQuakeBody))
	}))
	defer srv.Close()

	q := NewQuake()
	q.buildClient()
	q.baseURL = srv.URL

	res := q.fetchPage(context.Background(), "app=\"nginx\"", 1, 100, "dummy-key")
	if res.Err != nil {
		t.Fatalf("fetchPage 返回错误: %v", res.Err)
	}
	if !res.HasTotal || res.Total != 2 {
		t.Fatalf("total 应为 2，实际 HasTotal=%v Total=%d", res.HasTotal, res.Total)
	}
	if len(res.Assets) != 2 {
		t.Fatalf("应解析出 2 条资产，实际 %d", len(res.Assets))
	}

	// 第一条：有 domain，port=8443，title=Example Login
	a0 := res.Assets[0]
	if a0.Port != 8443 {
		t.Errorf("第一条 Port 应为 8443（取顶层 item.port），实际 %d", a0.Port)
	}
	if a0.Title == "" || a0.Raw["title"] != "Example Login" {
		t.Errorf("第一条 title 应为 Example Login（service.http.title），实际 Raw[title]=%q", a0.Raw["title"])
	}
	if a0.Host != "web.example.com" {
		t.Errorf("第一条 Host 应为 web.example.com（顶层 domain），实际 %q", a0.Host)
	}
	if a0.Host == "http" {
		t.Errorf("第一条 Host 不应是服务类型 'http'（曾误取 service.name）")
	}
	if a0.Raw["service"] != "http" {
		t.Errorf("第一条 Raw[service] 应为 http，实际 %q", a0.Raw["service"])
	}

	// 第二条：无 domain，Host 回退为 ip；port=22
	a1 := res.Assets[1]
	if a1.Port != 22 {
		t.Errorf("第二条 Port 应为 22，实际 %d", a1.Port)
	}
	if a1.Host != "1.2.3.4" {
		t.Errorf("第二条 domain 为空时 Host 应回退为 ip 1.2.3.4，实际 %q", a1.Host)
	}

	// 关键回归：两条同 IP 但不同 port，去重 key 必须不同（曾因 port=0 + host=服务名塌成一条）。
	if a0.Key() == a1.Key() {
		t.Errorf("同 IP 不同端口的两条资产 Key 不应相同：a0.Key=%q a1.Key=%q", a0.Key(), a1.Key())
	}
}
