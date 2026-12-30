package assetx

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
)

func TestHistoricalJSDeliveryPreservesVersionsRoutesAndEntriesWithoutLiveObservations(t *testing.T) {
	observed := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	logical := "https://app.service.example.test/static/app.js"
	result := &jscrawl.Result{}
	for index, archived := range []string{"2023-01-02T00:00:00Z", "2024-01-02T00:00:00Z"} {
		hash := strings.Repeat(fmt.Sprintf("%x", index+1), 64)
		result.Pages = append(result.Pages, &jscrawl.Page{
			URL: logical, Historical: true, ArchivedAt: archived, ArchiveDigest: fmt.Sprint(index), SnapshotURL: "https://web.archive.org/web/fixture/" + logical,
			Source: "wayback", Status: 200, BodySHA256: hash, BodyLen: 4096, ContentType: "application/javascript",
			Discoveries: []*jscrawl.ApplicationDiscovery{
				{URL: "https://hidden.service.example.test/entry/", Host: "hidden.service.example.test", InScope: true},
				{URL: "https://outside.example.test/", InScope: false},
			},
		})
		result.JavaScript = append(result.JavaScript, &jscrawl.JavaScriptFile{URL: logical, Historical: true, ArchivedAt: archived, BodySHA256: hash, IsKey: true, KeyScore: index + 30})
	}
	for index := 0; index < 601; index++ {
		result.Routes = append(result.Routes, &jscrawl.Route{Value: fmt.Sprintf("/api/route%d", index), Methods: []string{"GET"}, Sources: []string{logical}})
	}
	result.Routes = append(result.Routes,
		&jscrawl.Route{Value: "/admin/:id", Sources: []string{logical}},
		&jscrawl.Route{Value: "https://outside.example.test/api/", Sources: []string{logical}},
		&jscrawl.Route{Value: "/other-page", Sources: []string{"https://other.service.example.test/unrelated.js"}},
	)
	allow := func(address string) bool {
		parsed, _ := url.Parse(address)
		return parsed != nil && strings.HasSuffix(parsed.Hostname(), ".service.example.test")
	}
	assets := FromHistoricalJSCrawl(result, observed, allow)
	if len(assets) != 2*(1+601+1+1) {
		t.Fatalf("historical routes were truncated: %d", len(assets))
	}
	versions := map[string]string{}
	for _, asset := range assets {
		if asset.Type != "other" || asset.StatusCode != 0 || asset.BodySize != 0 || !contains(asset.Tags, "historical") || strings.Contains(asset.URL, "outside.") || strings.Contains(asset.URL, "other-page") {
			t.Fatalf("historical data became a live or out-of-scope asset: %+v", asset)
		}
		extra := asset.Extra.(map[string]any)
		history := extra["history"].(map[string]any)
		if history["current_state"] != "unverified" || history["origin_url"] != logical || asset.LastSeen != history["archived_at"] {
			t.Fatalf("historical provenance lost: %+v", asset)
		}
		if asset.URL == logical {
			script := extra["js_files"].([]any)[0].(map[string]any)
			versions[asset.LastSeen] = script["sha256"].(string)
			if script["archived_at"] != asset.LastSeen || script["historical"] != true {
				t.Fatal("JS version provenance lost")
			}
		}
	}
	if versions["2023-01-02T00:00:00Z"] != strings.Repeat("1", 64) || versions["2024-01-02T00:00:00Z"] != strings.Repeat("2", 64) {
		t.Fatalf("one URL's capture hash replaced another: %v", versions)
	}
	result.Pages[0].Err = "archive fetch failed"
	result.Pages[1].Historical = false
	if got := FromHistoricalJSCrawl(result, observed, allow); len(got) != 0 {
		t.Fatal("failed or live pages were published as historical evidence")
	}
}
