package webcandidate

import (
	"net/http"
	"testing"
)

func TestResponseAssessmentDistinguishesLayersWithoutInferringWAF(t *testing.T) {
	for _, item := range []struct {
		status                    int
		header                    http.Header
		body, title, layer, state string
	}{
		{404, nil, `<h1>404</h1><center>nginx</center>`, "", "web_server", "not_found"},
		{404, nil, `{"error_msg":"404 Route Not Found"}`, "", "gateway", "not_found"},
		{404, nil, `Whitelabel Error Page`, "", "application", "not_found"},
		{403, http.Header{"Cf-Ray": []string{"fixture"}}, "ordinary app denied", "", "unknown", "forbidden"},
		{403, nil, "Cloudflare Ray ID", "", "cdn_waf", "forbidden"},
		{200, nil, "missing", "Page Not Found", "unknown", "suspected_soft_not_found"},
		{0, nil, "", "", "transport", "no_http_response"},
	} {
		result := AssessResponse(item.status, item.header, []byte(item.body), item.title)
		if result.Layer != item.layer || result.State != item.state {
			t.Errorf("status=%d result=%+v", item.status, result)
		}
	}
}
