package virustotal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassifyHelpers(t *testing.T) {
	// isIP 必须用真正的 IP 解析，而非"含点"。
	if !isIP("1.2.3.4") {
		t.Error("1.2.3.4 应判为 IP")
	}
	if isIP("example.com") {
		t.Error("example.com 不应判为 IP（此前 strings.Contains 会误判）")
	}
	if !isIP("::1") {
		t.Error("::1 应判为 IP")
	}
	// isDomain：普通域名此前恒 false，这里必须为 true。
	if !isDomain("example.com") {
		t.Error("example.com 应判为域名（此前 isDomain 恒 false）")
	}
	if isDomain("1.2.3.4") {
		t.Error("IP 不应判为域名")
	}
	// isHash：等长但含非十六进制字符不应判为哈希。
	if isHash(strings.Repeat("g", 32)) {
		t.Error("含非十六进制字符不应判为哈希")
	}
	if !isHash(strings.Repeat("a", 32)) {
		t.Error("32 位十六进制应判为哈希")
	}
}

// TestQueryDomainExtractsSubdomainsAndResolutions 验证 v2 domain report
// 解析的是 subdomains + resolutions，而非不存在的顶层 positives/total。
func TestQueryDomainExtractsSubdomainsAndResolutions(t *testing.T) {
	const body = `{
      "response_code": 1,
      "subdomains": ["a.example.com", "*.b.example.com", "A.EXAMPLE.COM"],
      "resolutions": [
        {"last_resolved": "2020-01-01 00:00:00", "ip_address": "1.2.3.4"},
        {"last_resolved": "2019-01-01 00:00:00", "ip_address": "5.6.7.8"}
      ]
    }`
	var gotPath, gotResource string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotResource = r.URL.Query().Get("domain")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	v := NewVirusTotal()
	v.SetKey("k")
	v.baseURL = srv.URL

	assets, err := v.queryDomain(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("queryDomain error: %v", err)
	}
	if gotPath != "/domain/report" || gotResource != "example.com" {
		t.Fatalf("请求路径/参数不对: path=%s domain=%s", gotPath, gotResource)
	}
	// 3 个子域(去重/归一化后 a.example.com、b.example.com) + 2 个 resolution。
	subs := map[string]bool{}
	pdns := 0
	for _, a := range assets {
		for _, tag := range a.Tags {
			if tag == "subdomain" {
				subs[a.Domain] = true
			}
			if tag == "pdns" {
				pdns++
			}
		}
	}
	if !subs["a.example.com"] {
		t.Error("应提取子域 a.example.com")
	}
	if !subs["b.example.com"] {
		t.Error("通配符 *.b.example.com 应剥前缀为 b.example.com")
	}
	if subs["*.b.example.com"] {
		t.Error("通配符前缀未剥离")
	}
	if pdns != 2 {
		t.Errorf("应有 2 条 passive DNS 记录，实际 %d", pdns)
	}
}

// TestQueryURLEscapesResource 验证 URL 作为 resource 被正确转义（此前 base64Encode 空实现直接拼接）。
func TestQueryURLEscapesResource(t *testing.T) {
	var gotResource string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go 的 http 服务端会自动解码 query，gotResource 应还原成原始 URL。
		gotResource = r.URL.Query().Get("resource")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"response_code":1,"positives":0,"total":70}`))
	}))
	defer srv.Close()

	v := NewVirusTotal()
	v.SetKey("k")
	v.baseURL = srv.URL

	raw := "https://a.com/x?y=1&z=2"
	if _, err := v.queryURL(context.Background(), raw); err != nil {
		t.Fatalf("queryURL error: %v", err)
	}
	if gotResource != raw {
		t.Errorf("resource 应完整转义传递为 %q，实际服务端收到 %q", raw, gotResource)
	}
}
