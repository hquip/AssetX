package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHistoricalSourceMapRoutesRetainSourceForDelivery(t *testing.T) {
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"file":"app.js","sources":["src/app.js"],"sourcesContent":["fetch('/api' + '/from-map');"]}`)
	}))
	defer archive.Close()
	logical := "https://app.example.test/static/app.js.map"
	result := CrawlHistorical(context.Background(), Config{UseAST: true}, []HistoricalSnapshot{{URL: logical, SnapshotURL: archive.URL, StatusCode: 200, MIMEType: "application/json", Digest: "map", ArchivedAt: "2024-01-02T00:00:00Z"}})
	found := false
	for _, route := range result.Routes {
		if route.Value == "/api/from-map" {
			for _, source := range route.Sources {
				found = found || source == logical
			}
		}
	}
	if !found {
		t.Fatalf("recovered SourceMap route lacks historical source: %+v", result.Routes)
	}
}

func TestArchiveErrorPageIsNotParsedAsHistoricalJS(t *testing.T) {
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		fmt.Fprint(w, `<script>fetch('/api/fake-history')</script>`)
	}))
	defer archive.Close()
	result := CrawlHistorical(context.Background(), Config{}, []HistoricalSnapshot{{URL: "https://app.example.test/app.js", SnapshotURL: archive.URL, StatusCode: 200, MIMEType: "application/javascript"}})
	if len(result.Pages) != 1 || !strings.Contains(result.Pages[0].Err, "404") || len(result.Routes) != 0 || len(result.Pages[0].HaEMatches) != 0 {
		t.Fatalf("archive error became content: %+v", result)
	}
}
