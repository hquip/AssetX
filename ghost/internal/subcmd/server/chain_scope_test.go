package server

import (
	"encoding/json"
	"testing"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestActiveChainPreservesDelegatedScope(t *testing.T) {
	pv := extractChainPivots([]string{"service.example.test"}, []*models.Asset{{Host: "api.service.example.test", IP: "203.0.113.9", CertDomains: []string{"unrelated.test", "admin.example.test", "other.service.example.test"}}})
	pv, allow := scopeChainPivots(pv, []string{"service.example.test"}, []core.ProjectScope{{ScopeType: "root_domain", Value: "service.example.test"}, {ScopeType: "exclude", Value: "private.service.example.test"}})
	if len(pv.Roots) != 1 {
		t.Fatalf("roots=%v", pv.Roots)
	}
	if _, ok := pv.Roots["service.example.test"]; !ok {
		t.Fatalf("expanded to parent: %v", pv.Roots)
	}
	if len(pv.IPs) != 0 {
		t.Fatalf("derived IPs must not expand scope: %v", pv.IPs)
	}
	if len(pv.SANs) != 1 {
		t.Fatalf("SANs=%v", pv.SANs)
	}
	for _, raw := range []string{"https://admin.example.test/", "https://unrelated.test/", "https://private.service.example.test/"} {
		if allow(raw) {
			t.Fatalf("allowed %s", raw)
		}
	}
}

func TestWebScopeDistinguishesHostWildcardAndURL(t *testing.T) {
	spec := projectWebScope{Include: []webScopeItem{{Kind: "host", Value: "example.test"}, {Kind: "wildcard", Value: "service.example.test"}, {Kind: "url", Value: "https://shared.test/company/"}}, Exclude: []webScopeItem{{Kind: "url", Value: "https://service.example.test/payment"}}}
	encoded, _ := json.Marshal(spec)
	parsed := readProjectWebScope([]core.ProjectScope{{Note: webScopeMarker + string(encoded)}})
	for _, raw := range []string{"https://example.test/", "https://api.service.example.test/", "https://shared.test/company/api"} {
		if !parsed.allowed(raw) {
			t.Fatalf("rejected %s", raw)
		}
	}
	for _, raw := range []string{"https://other.example.test/", "https://shared.test/other/", "https://service.example.test/payment/card", "https://thirdparty.test/"} {
		if parsed.allowed(raw) {
			t.Fatalf("allowed %s", raw)
		}
	}
}

func TestActiveChainExactHostAndPathExclusions(t *testing.T) {
	scopes := []core.ProjectScope{{ScopeType: "root_domain", Value: "exact.example.test"}, {ScopeType: "exclude", Value: `re:(?i)^(?:https?://)?(?:[^./:]+\.)+exact\.example\.test(?::[0-9]+)?(?:/|$)`}, {ScopeType: "exclude", Value: "https://exact.example.test/payment"}}
	pv := extractChainPivots([]string{"exact.example.test"}, nil)
	pv, allow := scopeChainPivots(pv, []string{"exact.example.test"}, scopes)
	if len(pv.Roots) != 0 {
		t.Fatalf("exact host enumerated: %v", pv.Roots)
	}
	if !allow("https://exact.example.test/") || allow("https://child.exact.example.test/") || allow("https://exact.example.test/payment/card") {
		t.Fatal("scope exclusion lost")
	}
}
