package shodan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// mockShodanBody 模拟 Shodan host/search 响应。
// 关键：网页标题在 http.title（不是顶层 title）。
const mockShodanBody = `{
  "matches": [
    {
      "ip_str": "1.2.3.4",
      "port": 443,
      "hostnames": ["web.example.com"],
      "http": {"title": "Example Home"},
      "product": "nginx",
      "location": {"country_name": "China"},
      "os": null
    }
  ],
  "total": 1
}`

// TestFetchPageTitlePath 锁死 shodan.go 的 title 取值：应为 http.title。
// 曾写成顶层 item.title（Shodan banner 无此字段）→ 标题恒空。
func TestFetchPageTitlePath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(mockShodanBody))
	}))
	defer srv.Close()

	s := NewShodan()
	s.buildClient()
	s.baseURL = srv.URL

	res := s.fetchPage(context.Background(), "nginx", 1, 100, "dummy-key")
	if res.Err != nil {
		t.Fatalf("fetchPage 返回错误: %v", res.Err)
	}
	if len(res.Assets) != 1 {
		t.Fatalf("应解析出 1 条资产，实际 %d", len(res.Assets))
	}
	a := res.Assets[0]
	if a.Raw["title"] != "Example Home" {
		t.Errorf("title 应为 Example Home（http.title），实际 Raw[title]=%q", a.Raw["title"])
	}
	if a.Port != 443 {
		t.Errorf("Port 应为 443，实际 %d", a.Port)
	}
	if a.Host != "web.example.com" {
		t.Errorf("Host 应为 web.example.com，实际 %q", a.Host)
	}
}
