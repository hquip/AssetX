package webcandidate

import (
	"encoding/json"
	"net/http"
	"strings"
)

// ResponseAssessment describes evidence, without equating a status code with
// the presence of a WAF or with application ownership.
type ResponseAssessment struct {
	Layer      string   `json:"layer"`
	State      string   `json:"state"`
	Confidence string   `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
}

func AssessResponse(status int, headers http.Header, body []byte, title string) ResponseAssessment {
	result := ResponseAssessment{Layer: "unknown", State: "reachable", Confidence: "low"}
	switch {
	case status == 0:
		result.Layer = "transport"
		result.State = "no_http_response"
		result.Confidence = "high"
		return result
	case status == 401:
		result.State = "authentication_required"
	case status == 403:
		result.State = "forbidden"
	case status == 404:
		result.State = "not_found"
	case status >= 500:
		result.State = "server_error"
	}
	text := strings.ToLower(string(body[:min(len(body), 64*1024)]))
	mark := func(layer, confidence, evidence string) {
		result.Layer = layer
		result.Confidence = confidence
		result.Evidence = append(result.Evidence, evidence)
	}
	switch {
	case strings.Contains(text, `"error_msg":"404 route not found"`) || strings.Contains(text, `"error_msg": "404 route not found"`):
		mark("gateway", "high", "apisix_route_error")
	case strings.Contains(text, `"message":"no route matched with those values"`) || strings.Contains(text, `"message": "no route matched with those values"`):
		mark("gateway", "high", "kong_route_error")
	case strings.Contains(text, "cf-chl-") || strings.Contains(text, "cloudflare ray id") || strings.Contains(text, "attention required! | cloudflare") || headers.Get("CF-Mitigated") == "challenge":
		mark("cdn_waf", "high", "cloudflare_challenge_or_error_page")
	case strings.Contains(text, "sucuri website firewall") || strings.Contains(text, "request blocked by the security rules"):
		mark("cdn_waf", "medium", "explicit_firewall_message")
	case strings.Contains(text, "whitelabel error page"):
		mark("application", "high", "spring_error_page")
	case strings.Contains(text, "using the urlconf defined in") || strings.Contains(text, "django tried these url patterns"):
		mark("application", "high", "django_error_page")
	case strings.Contains(text, "error 404--not found") || strings.Contains(text, "hypertext transfer protocol -- http/1.1"):
		mark("application", "medium", "weblogic_error_page")
	case (status == 403 || status == 404 || status >= 500) && strings.Contains(text, "<center>nginx</center>"):
		mark("web_server", "high", "nginx_default_error_page")
	case (status == 403 || status == 404 || status >= 500) && strings.Contains(text, "apache tomcat") && strings.Contains(text, "http status"):
		mark("web_server", "medium", "tomcat_error_page")
	default:
		var object map[string]any
		if json.Unmarshal(body, &object) == nil && (object["error"] != nil || object["errors"] != nil) && (object["path"] != nil || object["status"] != nil || object["code"] != nil) {
			mark("application", "medium", "structured_application_error")
		}
	}
	if status >= 200 && status < 300 {
		title = strings.ToLower(strings.TrimSpace(title))
		if title == "404 not found" || title == "page not found" || title == "404 - not found" || strings.Contains(title, "页面不存在") || strings.Contains(title, "页面未找到") {
			result.State = "suspected_soft_not_found"
			result.Evidence = append(result.Evidence, "not_found_title_with_success_status")
		}
	}
	return result
}
