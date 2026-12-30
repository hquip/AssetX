package wayback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hquip/agent_ai/pkg/source"
	"github.com/hquip/agent_ai/pkg/source/historicalurl"
)

func TestSearchParsesAndFiltersHighValueCDXRecords(t *testing.T) {
	queries := make(chan string, 1)
	cdx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
  ["original","timestamp","mimetype","statuscode","digest"],
  ["https://app.example.test/static/main.a1b2c3d4.js","20240101010101","application/javascript","200","JS-A"],
  ["https://app.example.test/static/main.a1b2c3d4.js","20240202020202","application/javascript","200","JS-B"],
  ["https://app.example.test/static/main.a1b2c3d4.js.map","20240202020303","application/json","200","MAP-A"],
  ["https://app.example.test/_next/build-manifest.json","20240202020404","application/json","200","MANIFEST-A"],
  ["https://api.example.test/v1/users?id=7","20240202020505","application/json","401","API-A"],
  ["https://cdn.example.test/images/logo.png","20240202020606","image/png","200","IMAGE-A"],
  ["https://app.example.test/vendor/jquery.min.js","20240202020707","application/javascript","200","LIB-A"]
]`))
	}))
	defer cdx.Close()

	wb := New()
	wb.endpoint = cdx.URL
	assets, err := wb.Search(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case rawQuery := <-queries:
		if !strings.Contains(rawQuery, "fl=original%2Ctimestamp%2Cmimetype%2Cstatuscode%2Cdigest") ||
			strings.Contains(rawQuery, "collapse=") || !strings.Contains(rawQuery, "showResumeKey=true") || !strings.Contains(rawQuery, "matchType=domain") {
			t.Fatalf("unexpected CDX query=%q", rawQuery)
		}
	default:
		t.Fatal("CDX query was not captured")
	}

	archiveCount := 0
	subdomains := map[string]bool{}
	digests := map[string]bool{}
	categories := map[string]bool{}
	for _, asset := range assets {
		if asset.URL == "" {
			subdomains[asset.Host] = true
			continue
		}
		archiveCount++
		digests[asset.Raw["digest"]] = true
		categories[asset.Raw["historical_category"]] = true
		if strings.Contains(asset.URL, "logo.png") || strings.Contains(asset.URL, "jquery.min.js") {
			t.Fatalf("noise URL was retained: %+v", asset)
		}
		if asset.Raw["snapshot_raw_url"] == "" || asset.Raw["archived_at"] == "" || asset.Raw["historical_score"] == "" {
			t.Fatalf("historical provenance missing: %+v", asset.Raw)
		}
	}
	if archiveCount != 5 || !digests["JS-A"] || !digests["JS-B"] || !digests["MAP-A"] || !digests["MANIFEST-A"] || !digests["API-A"] {
		t.Fatalf("high-value archives=%d digests=%v assets=%+v", archiveCount, digests, assets)
	}
	for _, category := range []string{"javascript", "source_map", "manifest", "api"} {
		if !categories[category] {
			t.Fatalf("missing historical category %q: %v", category, categories)
		}
	}
	for _, host := range []string{"app.example.test", "api.example.test", "cdn.example.test"} {
		if !subdomains[host] {
			t.Fatalf("historical subdomain %q missing: %v", host, subdomains)
		}
	}
}

func TestNewArchiveAssetPopulatesVisibleURLIdentity(t *testing.T) {
	const rawURL = "https://API.Example.com:8443/.well-known/assetlinks.json?x=1"
	a, host := newArchiveAsset(rawURL, "20250714160459", "application/json", "200")
	if a == nil {
		t.Fatal("newArchiveAsset returned nil")
	}
	if host != "api.example.com" || a.Host != host {
		t.Fatalf("host=%q asset.host=%q", host, a.Host)
	}
	if a.Protocol != "https" || a.Port != 8443 {
		t.Fatalf("protocol/port=%q/%d, want https/8443", a.Protocol, a.Port)
	}
	if a.Title != "[200] application/json" {
		t.Fatalf("title=%q", a.Title)
	}
	if !strings.HasPrefix(a.Raw["dedup_key"], "archive:") || a.Raw["snapshot"] == "" {
		t.Fatalf("missing URL identity metadata: %+v", a.Raw)
	}
	if got := a.Key(); !strings.HasPrefix(got, "archive:") {
		t.Fatalf("Key()=%q, want URL key", got)
	}
}

func TestNewArchiveAssetKeepsPathsDistinct(t *testing.T) {
	a, _ := newArchiveAsset("https://example.com/a", "20240101000000", "text/html", "200")
	b, _ := newArchiveAsset("https://example.com/b", "20240101000001", "text/html", "200")
	if a.Port != 443 || b.Port != 443 {
		t.Fatalf("default HTTPS ports not populated: %d %d", a.Port, b.Port)
	}
	if a.Key() == b.Key() {
		t.Fatalf("different archived paths collapsed to %q", a.Key())
	}
}

func TestNewArchiveAssetRejectsRelativeURL(t *testing.T) {
	if a, _ := newArchiveAsset("/relative/path", "", "", ""); a != nil {
		t.Fatalf("relative URL should not create a host asset: %+v", a)
	}
}

func TestHighValueArchiveAssetPreservesHistoricalProvenance(t *testing.T) {
	decision := historicalurl.Classify(historicalurl.Candidate{
		URL: "https://app.example.com/static/main.a1b2c3d4.js", MIMEType: "application/javascript",
		StatusCode: 200, Timestamp: "20240102112233", Digest: "ABC123",
	})
	asset, _ := newArchiveAssetWithDecision(
		"https://app.example.com/static/main.a1b2c3d4.js", "20240102112233",
		"application/javascript", "200", "ABC123", decision,
	)
	if asset == nil || asset.Raw["digest"] != "ABC123" || asset.Raw["archived_at"] != "2024-01-02T11:22:33Z" {
		t.Fatalf("historical provenance=%+v", asset)
	}
	if asset.Raw["snapshot_raw_url"] != "https://web.archive.org/web/20240102112233id_/https://app.example.com/static/main.a1b2c3d4.js" {
		t.Fatalf("raw snapshot=%q", asset.Raw["snapshot_raw_url"])
	}
	if asset.Raw["historical_category"] != "javascript" || asset.Raw["historical_score"] == "" ||
		!strings.Contains(asset.Raw["historical_reasons"], "business_script_name") {
		t.Fatalf("historical classification=%+v", asset.Raw)
	}
	if !containsTag(asset.Tags, "historical") || !containsTag(asset.Tags, "high-value") || !containsTag(asset.Tags, "history:javascript") {
		t.Fatalf("historical tags=%v", asset.Tags)
	}
}

func TestRawSnapshotURLRejectsInvalidTimestamp(t *testing.T) {
	if got := rawSnapshotURL("https://example.com/app.js", "bad"); got != "" {
		t.Fatalf("invalid timestamp produced snapshot %q", got)
	}
}

func containsTag(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestSearchKeepsBusinessPathsAndFiltersKnownNoise(t *testing.T) {
	cdx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("collapse") != "" {
			t.Error("Digest-only edge collapsing would hide distinct business paths")
		}
		fmt.Fprint(w, `[["original","timestamp","mimetype","statuscode","digest"],
["https://app.example.test/products/","20240101010101","text/html","200","SAME"],
["https://app.example.test/support/","20240101010101","text/html","200","SAME"],
["https://app.example.test/legacy/list.aspx","20240101010101","text/html","404","LEGACY"],
["https://app.example.test/data/countries.json","20240101010101","application/json","200","DATA"],
["https://app.example.test/icons/logo.png","20240101010101","image/png","200","IMAGE"],
["https://app.example.test/styles/main.css","20240101010101","text/css","200","STYLE"],
["https://app.example.test/vendor/jquery.min.js","20240101010101","text/javascript","200","LIB"],
["https://app.example.test/assets/gtag.js","20240101010101","text/javascript","200","TRACK"],
["https://app.example.test/static/main.js","20240101010101","text/javascript","200","JS"]]`)
	}))
	defer cdx.Close()
	wb := New()
	wb.endpoint = cdx.URL
	assets, err := wb.Search(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	for _, asset := range assets {
		if asset.URL == "" {
			continue
		}
		paths[asset.URL] = true
		if asset.Raw["historical_category"] == "business_path" && (!containsTag(asset.Tags, "historical-path") || containsTag(asset.Tags, "high-value")) {
			t.Fatalf("ordinary path promoted or unmarked: %+v", asset)
		}
	}
	if len(paths) != 5 || !paths["https://app.example.test/products/"] || !paths["https://app.example.test/support/"] || !paths["https://app.example.test/legacy/list.aspx"] || !paths["https://app.example.test/data/countries.json"] {
		t.Fatalf("business path inventory=%v", paths)
	}
	if err := wb.SetConfig(map[string]any{"include_business_paths": false}); err != nil {
		t.Fatal(err)
	}
	strict, err := wb.Search(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, asset := range strict {
		if asset.URL != "" && asset.URL != "https://app.example.test/static/main.js" {
			t.Fatalf("strict mode retained %s", asset.URL)
		}
	}
}

func TestZeroLimitFollowsResumeKeysPastFormer5000Cap(t *testing.T) {
	var requests atomic.Int32
	cdx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		start, _ := strconv.Atoi(r.URL.Query().Get("resumeKey"))
		rows := [][]string{{"original", "timestamp", "mimetype", "statuscode", "digest"}}
		end := start + 1000
		if end > 5001 {
			end = 5001
		}
		for index := start; index < end; index++ {
			rows = append(rows, []string{fmt.Sprintf("https://app.example.test/catalog/%d", index), "20240101010101", "text/html", "200", "SAME-CONTENT"})
		}
		if end < 5001 {
			rows = append(rows, []string{}, []string{strconv.Itoa(end)})
		}
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer cdx.Close()
	wb := New()
	wb.endpoint = cdx.URL
	assets, err := wb.Search(context.Background(), "example.test", source.WithMaxAssets(0))
	if err != nil {
		t.Fatal(err)
	}
	urls := map[string]bool{}
	for _, asset := range assets {
		if asset.URL != "" {
			urls[asset.URL] = true
		}
	}
	if len(urls) != 5001 || requests.Load() != 6 {
		t.Fatalf("unlimited paths=%d requests=%d", len(urls), requests.Load())
	}
	bounded, err := wb.Search(context.Background(), "example.test", source.WithMaxAssets(2))
	if err != nil || len(bounded) != 2 {
		t.Fatalf("positive limit=%d err=%v", len(bounded), err)
	}
}

func TestPagingDeduplicatesByURLAndDigestAndKeepsLatestEvidence(t *testing.T) {
	cdx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resumeKey") == "" {
			fmt.Fprint(w, `[["original","timestamp","mimetype","statuscode","digest"],["https://app.example.test/products/","20240101010101","text/html","200","SHARED"],["https://app.example.test/main.js","20240101010101","text/javascript","200","JS-A"],[],["page2"]]`)
		} else {
			fmt.Fprint(w, `[["original","timestamp","mimetype","statuscode","digest"],["https://app.example.test/products/","20240201010101","text/html","200","SHARED"],["https://app.example.test/support/","20240201010101","text/html","200","SHARED"],["https://app.example.test/main.js","20240201010101","text/javascript","200","JS-B"]]`)
		}
	}))
	defer cdx.Close()
	wb := New()
	wb.endpoint = cdx.URL
	assets, err := wb.Search(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, asset := range assets {
		if asset.URL == "" {
			continue
		}
		count++
		if strings.HasSuffix(asset.URL, "/products/") && asset.Raw["timestamp"] != "20240201010101" {
			t.Fatal("dedup kept stale evidence")
		}
	}
	if count != 4 {
		t.Fatalf("URL/digest versions=%d", count)
	}
}

func TestPagingFailureReturnsCollectedPaths(t *testing.T) {
	for _, repeated := range []bool{false, true} {
		t.Run(fmt.Sprint(repeated), func(t *testing.T) {
			cdx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !repeated && r.URL.Query().Get("resumeKey") != "" {
					w.WriteHeader(503)
					return
				}
				fmt.Fprint(w, `[["original","timestamp","mimetype","statuscode","digest"],["https://app.example.test/products/","20240101010101","text/html","200","A"],[],["same"]]`)
			}))
			defer cdx.Close()
			wb := New()
			wb.endpoint = cdx.URL
			assets, err := wb.Search(context.Background(), "example.test")
			if err == nil || len(assets) != 2 {
				t.Fatalf("partial paths=%d err=%v", len(assets), err)
			}
		})
	}
}

func TestSearchCancellationAndMalformedCDXAreErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wb := New()
	wb.endpoint = "https://example.invalid/cdx"
	if _, err := wb.Search(ctx, "example.test"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel=%v", err)
	}
	for _, body := range []string{"maintenance", `{"error":"unavailable"}`, `[["timestamp"],["20240101010101"]]`} {
		if _, _, err := parseCDXPage(body); err == nil {
			t.Fatalf("invalid CDX accepted: %q", body)
		}
	}
	if _, key, err := parseCDXPage("[[\"original\",\"timestamp\"],[\"https://example.test/a\",\"20240101010101\"]]\n[\"next\"]"); err != nil || key != "next" {
		t.Fatalf("separate resume array=%q err=%v", key, err)
	}
}
