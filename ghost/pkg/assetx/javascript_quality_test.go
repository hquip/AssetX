package assetx

import (
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"testing"
	"time"
)

func TestHTMLAndFailedResourcesRemainObservationsWithoutJavaScriptArtifacts(t *testing.T) {
	for _, p := range []*jscrawl.Page{
		{URL: "https://app.test/app.js", Status: 200, ContentType: "text/html"},
		{URL: "https://app.test/app.js", Status: 200, ContentType: "text/plain", BodyIsHTML: true},
		{URL: "https://app.test/app.js", Status: 404, ContentType: "application/javascript"},
	} {
		if IsJavaScriptPage(p) {
			t.Fatalf("false JS: %+v", p)
		}
		assets := FromJSCrawl(&jscrawl.Result{Pages: []*jscrawl.Page{p}}, time.Now())
		if len(assets) != 1 {
			t.Fatal("HTTP evidence removed")
		}
		extra := assets[0].Extra.(map[string]any)
		if extra["js_files"] != nil || extra["script_response"] == nil {
			t.Fatal("artifact exclusion/provenance missing")
		}
	}
	if !IsJavaScriptPage(&jscrawl.Page{URL: "https://app.test/app.js", Status: 200, ContentType: "text/plain"}) {
		t.Fatal("genuine wrong-MIME JS lost")
	}
}
