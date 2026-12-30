package server

import "testing"

func TestPublicSuffixTargetsDoNotExpandProjectScope(t *testing.T) {
	for _, target := range []string{"co.th", "com", "*.com.cn", "https://co.uk/"} {
		if !isPublicSuffixTarget(target) {
			t.Errorf("public suffix admitted: %s", target)
		}
	}
	for _, target := range []string{"example.co.th", "example.test", "github.io", "localhost", "192.0.2.1", "domain==example.com", "company==Example Inc", "https://www.example.co.uk/"} {
		if isPublicSuffixTarget(target) {
			t.Errorf("valid target rejected: %s", target)
		}
	}
	req := searchReq{ProjectID: 1, Targets: []string{"co.th", "shop.example.co.th", "192.0.2.1"}}
	if got := normalizeRunTargets(&req); len(got) != 2 {
		t.Fatalf("unexpected targets: %v", got)
	}
}
