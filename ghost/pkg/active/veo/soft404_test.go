package veo

import (
	"fmt"
	"testing"

	"github.com/hquip/agent_ai/internal/veo/types"
)

func TestDynamicMissingPageNormalizationKeepsRealDirectories(t *testing.T) {
	var samples []*types.HTTPResponse
	for index := 1; index <= 3; index++ {
		samples = append(samples, &types.HTTPResponse{URL: fmt.Sprintf("https://example.test/absent%d", index), StatusCode: 200, ContentType: "text/html", Body: fmt.Sprintf(`<h1>Page not found</h1><p>/absent%d</p><p>request_id="request%d12345" timestamp="2026-10-11T10:11:0%dZ"</p>`, index, index, index)})
	}
	baseline := learnMissingPage("https://example.test/", samples)
	if baseline == nil {
		t.Fatal("dynamic error baseline not learned")
	}
	missing := &types.HTTPResponse{URL: "https://example.test/ghost", StatusCode: 200, ContentType: "text/html", Body: `<h1>Page not found</h1><p>/ghost</p><p>request_id="request9912345" timestamp="2026-10-11T10:12:44Z"</p>`}
	if !baseline.matches(missing) {
		t.Fatal("dynamic missing page accepted as a real directory")
	}
	for _, body := range []string{`<h1>Administration</h1><p>request_id="request9912345"</p>`, `<h1>Page not found</h1><p>Access the actual help center here</p>`} {
		missing.Body = body
		if baseline.matches(missing) {
			t.Error("distinct real page filtered")
		}
	}
}
