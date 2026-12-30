package server

import (
	"fmt"
	"github.com/hquip/agent_ai/pkg/archivehttp"
	"github.com/hquip/agent_ai/pkg/models"
	"strings"
	"testing"
)

func TestArchiveVersionsSurviveSessionAndCheckpointDedup(t *testing.T) {
	assets := []*models.Asset{}
	for _, provider := range []string{"commoncrawl", "urlscan", "wayback"} {
		for _, digest := range []string{"old", "new"} {
			assets = append(assets, archivehttp.Record("https://example.test/main.js", provider, "20240101010101", "application/javascript", digest, 200))
		}
	}
	got := dedupPreserveAssets(append(assets, assets[0]))
	if len(got) != 6 {
		t.Fatalf("archive version evidence collapsed: %d", len(got))
	}
}

func TestHistoricalDiscoveryKeepsWaybackAndDeduplicatesSources(t *testing.T) {
	r := searchReq{Sources: []string{"wayback", "urlscan", "wayback"}, HistoricalDiscovery: true}
	expandHistoricalSources(&r)
	if strings.Join(r.Sources, ",") != "wayback,urlscan,commoncrawl,otx" {
		t.Fatalf("sources=%v", r.Sources)
	}
}
func TestCommonCrawlAndURLScanSnapshotsKeepAllVersionsAndScope(t *testing.T) {
	policy := projectAutoJSPolicy{roots: []string{"example.test"}}
	assets := []*models.Asset{}
	for i := 0; i < 6; i++ {
		a := models.NewAsset().WithURL("https://example.test/app.js").WithSource("commoncrawl").WithRaw("historical_category", "javascript").WithRaw("digest", fmt.Sprint(i)).WithRaw("warc_filename", "crawl-data/test/warc/file.warc.gz").WithRaw("warc_offset", "12").WithRaw("warc_length", "90")
		assets = append(assets, a)
	}
	assets = append(assets, models.NewAsset().WithURL("https://outside.test/app.js").WithSource("commoncrawl").WithRaw("historical_category", "javascript"))
	assets = append(assets, models.NewAsset().WithURL("https://example.test/").WithSource("urlscan").WithRaw("historical_category", "html").WithRaw("mimetype", "text/html").WithRaw("snapshot_raw_url", "https://urlscan.io/dom/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/"))
	got := projectHistoricalSnapshotsFromAssets(assets, policy, 0)
	if len(got) != 7 {
		t.Fatalf("versions/provider/scope mismatch: %+v", got)
	}
	if limited := projectHistoricalSnapshotsFromAssets(assets, policy, 2); len(limited) != 2 {
		t.Fatal("positive explicit limit ignored")
	}
}
func TestArchiveLocationRejectsUntrustedProviderAndPath(t *testing.T) {
	for _, raw := range []string{"https://urlscan.io.evil/dom/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/", "https://user:secret@urlscan.io/dom/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/"} {
		a := models.NewAsset().WithSource("urlscan").WithRaw("snapshot_raw_url", raw)
		if _, ok := historicalLocation(a); ok {
			t.Fatal("untrusted location accepted")
		}
	}
	a := models.NewAsset().WithSource("commoncrawl").WithRaw("warc_filename", "crawl-data/../../secrets.warc.gz").WithRaw("warc_offset", "1").WithRaw("warc_length", "9")
	if _, ok := historicalLocation(a); ok {
		t.Fatal("invalid WARC path accepted")
	}
}

func TestHistoricalGroupedResultsObeyProjectRootsAndExclusions(t *testing.T) {
	policy := projectAutoJSPolicy{roots: []string{"example.test"}, excludes: []string{"blocked.example.test"}}
	assets := []*models.Asset{models.NewAsset().WithURL("https://new.example.test/api/new"), models.NewAsset().WithURL("https://outside.test/api/other"), models.NewAsset().WithURL("https://blocked.example.test/api/blocked")}
	got := filterHistoricalProjectAssets("https://seed.example.test/", assets, policy)
	if len(got) != 1 || got[0].URL != "https://new.example.test/api/new" {
		t.Fatalf("wrong scoped grouping: %+v", got)
	}
}
