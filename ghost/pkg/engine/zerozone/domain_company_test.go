package zerozone

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDomainCompanyLookupUsesExactRootAndWWWFallback(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["query_type"] != "domain" {
			t.Error("domain company query uses wrong module")
		}
		if calls == 1 {
			if body["query"] != `domain==="example.test"` {
				t.Errorf("root query=%v", body["query"])
			}
			_, _ = w.Write([]byte(`{"code":0,"data":[{"domain":"unrelated.test","company":"Unrelated company"}]}`))
		} else {
			if body["query"] != `domain==="www.example.test"` {
				t.Errorf("www query=%v", body["query"])
			}
			_, _ = w.Write([]byte(`{"code":0,"data":[{"domain":"www.example.test","company":["测试科技有限公司","测试科技有限公司"],"icp":"京ICP备fixture"}]}`))
		}
	}))
	defer srv.Close()
	z := NewZeroZone()
	z.baseURL = srv.URL
	z.SetKey("fixture")
	companies, err := z.DomainCompanies(context.Background(), "example.test")
	if err != nil || len(companies) != 1 || companies[0] != "测试科技有限公司" || calls != 2 {
		t.Fatalf("companies=%v calls=%d err=%v", companies, calls, err)
	}
}
