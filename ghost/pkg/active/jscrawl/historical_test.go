package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCrawlHistoricalKeepsLogicalURLAndExtractsIntelligence(t *testing.T) {
	requests := 0
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const routes=[{path:"/admin/:id"}]; fetch("/api/history", {method:"POST"}); query Viewer { viewer { id } }`)
	}))
	defer archive.Close()
	logical := "https://app.example.test/static/main.js"
	result := CrawlHistorical(context.Background(), Config{
		MaxPages: 1, MaxDepth: 1, Concurrency: 1, Timeout: 2 * time.Second,
		SameHostOnly: true, UseAST: true,
	}, []HistoricalSnapshot{{
		URL: logical, SnapshotURL: archive.URL + "/snapshot", Timestamp: "20240102112233",
		ArchivedAt: "2024-01-02T11:22:33Z", MIMEType: "application/javascript",
		StatusCode: 200, Digest: "digest-a", Category: "javascript", Score: 90,
	}})
	if requests != 1 || len(result.Pages) != 1 || len(result.JavaScript) != 1 {
		t.Fatalf("historical crawl requests=%d pages=%+v js=%+v", requests, result.Pages, result.JavaScript)
	}
	page := result.Pages[0]
	if page.URL != logical || page.SnapshotURL != archive.URL+"/snapshot" || !page.Historical || page.ArchiveDigest != "digest-a" {
		t.Fatalf("historical page provenance=%+v", page)
	}
	file := result.JavaScript[0]
	if file.URL != logical || file.SnapshotURL != page.SnapshotURL || !file.Historical {
		t.Fatalf("historical JavaScript provenance=%+v", file)
	}
	routes := map[string]*Route{}
	for _, route := range result.Routes {
		routes[route.Value] = route
	}
	if routes["/api/history"] == nil || routes["/admin/:id"] == nil || routes["graphql:query:Viewer"] == nil {
		t.Fatalf("historical routes=%+v", result.Routes)
	}
}

func TestCrawlHistoricalParsesArchivedSourceMap(t *testing.T) {
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":3,"file":"app.js","sources":["src/app.ts"],"sourcesContent":["fetch('/api/from-map')"]}`)
	}))
	defer archive.Close()
	logical := "https://app.example.test/static/app.js.map"
	result := CrawlHistorical(context.Background(), Config{MaxPages: 1, Concurrency: 1, UseAST: true}, []HistoricalSnapshot{{
		URL: logical, SnapshotURL: archive.URL, MIMEType: "application/json", StatusCode: 200,
	}})
	if len(result.SourceMaps) != 1 || !result.SourceMaps[0].HasContent || result.SourceMaps[0].URL != logical {
		t.Fatalf("historical source map=%+v", result.SourceMaps)
	}
	found := false
	for _, endpoint := range result.Endpoints {
		if endpoint == "/api/from-map" {
			found = true
		}
	}
	if !found {
		t.Fatalf("source-map endpoint missing: %v", result.Endpoints)
	}
}

func TestCrawlHistoricalKeepsChangedDigestsForOneLogicalURL(t *testing.T) {
	var requests atomic.Int32
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/javascript")
		if r.URL.Path == "/old" {
			fmt.Fprint(w, `fetch("/api/old-version")`)
			return
		}
		fmt.Fprint(w, `fetch("/api/new-version")`)
	}))
	defer archive.Close()
	logical := "https://app.example.test/static/main.js"
	result := CrawlHistorical(context.Background(), Config{
		MaxPages: 4, MaxDepth: 1, Concurrency: 2, Timeout: 2 * time.Second,
	}, []HistoricalSnapshot{
		{URL: logical, SnapshotURL: archive.URL + "/old", MIMEType: "application/javascript", StatusCode: 200, Digest: "digest-a", ArchivedAt: "2024-01-01T00:00:00Z"},
		{URL: logical, SnapshotURL: archive.URL + "/new", MIMEType: "application/javascript", StatusCode: 200, Digest: "digest-b", ArchivedAt: "2024-02-01T00:00:00Z"},
		{URL: logical, SnapshotURL: archive.URL + "/duplicate", MIMEType: "application/javascript", StatusCode: 200, Digest: "digest-b", ArchivedAt: "2024-02-02T00:00:00Z"},
	})
	if requests.Load() != 2 || len(result.Pages) != 2 || len(result.JavaScript) != 2 {
		t.Fatalf("changed historical versions requests=%d pages=%+v js=%+v", requests.Load(), result.Pages, result.JavaScript)
	}
	digests := map[string]bool{}
	for _, page := range result.Pages {
		if page.URL != logical || !page.Historical {
			t.Fatalf("historical logical URL lost: %+v", page)
		}
		digests[page.ArchiveDigest] = true
	}
	if !digests["digest-a"] || !digests["digest-b"] {
		t.Fatalf("historical digest versions=%v", digests)
	}
	endpoints := map[string]bool{}
	for _, endpoint := range result.Endpoints {
		endpoints[endpoint] = true
	}
	if !endpoints["/api/old-version"] || !endpoints["/api/new-version"] {
		t.Fatalf("historical version endpoints=%v", result.Endpoints)
	}
}
