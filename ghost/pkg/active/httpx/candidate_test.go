package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProbePersistsWebCandidateClassification(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/forbidden":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<script src="/app.js"></script>`)
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, `{"error":"upstream"}`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/users")`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	prober := New(Config{Concurrency: 1, Timeout: 3 * time.Second, FollowRedirects: true})
	results := prober.Run(context.Background(), []string{
		server.URL + "/forbidden", server.URL + "/empty", server.URL + "/json", server.URL + "/app.js",
	}, nil)
	if len(results) != 4 {
		t.Fatalf("results=%d", len(results))
	}
	if !results[0].Alive || !results[0].JSCandidate || results[0].DirectJavaScript {
		t.Fatalf("403 HTML classification=%+v", results[0])
	}
	if !results[1].Alive || results[1].JSCandidate {
		t.Fatalf("204 classification=%+v", results[1])
	}
	if !results[2].Alive || results[2].JSCandidate {
		t.Fatalf("502 JSON classification=%+v", results[2])
	}
	if !results[3].Alive || !results[3].JSCandidate || !results[3].DirectJavaScript {
		t.Fatalf("JavaScript classification=%+v", results[3])
	}
	asset := results[0].ToAsset()
	if asset.Raw["alive"] != "true" || asset.Raw["js_candidate"] != "true" ||
		!strings.Contains(asset.Raw["candidate_reasons"], "html_content_type") {
		t.Fatalf("candidate metadata was not persisted: %#v", asset.Raw)
	}
}
