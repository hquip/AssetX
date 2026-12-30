package urlscan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCursorAndScopedJavaScriptResources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("API-Key") != "fixture-key" {
			t.Error("configured API key missing")
		}
		if strings.Contains(r.URL.Path, "/result/") {
			fmt.Fprintf(w, `{"data":{"requests":[{"request":{"request":{"url":"https://example.test/static/app.js"}},"response":{"hash":"%s","response":{"status":200,"mimeType":"application/javascript"}}},{"request":{"request":{"url":"https://outside.test/secret.js"}},"response":{"response":{"status":200}}}]}}`, strings.Repeat("a", 64))
			return
		}
		if r.URL.Query().Get("search_after") == "" {
			json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "page": map[string]string{"url": "https://example.test/old"}, "task": map[string]string{"time": "2026-01-01T00:00:00Z"}, "sort": []any{123, "first"}}}, "has_more": true})
			return
		}
		if r.URL.Query().Get("search_after") != "123,first" {
			t.Error("incorrect cursor")
		}
		w.Write([]byte(`{"results":[{"_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","page":{"url":"https://example.test/second"},"sort":[122,"second"]}],"has_more":false}`))
	}))
	defer srv.Close()
	s := NewURLScan()
	s.endpoint = srv.URL
	s.SetKey("fixture-key")
	s.client.CacheDir = t.TempDir()
	s.client.Interval = 0
	assets, err := s.Search(context.Background(), "example.test")
	if err != nil || len(assets) != 3 {
		t.Fatalf("count=%d error=%v", len(assets), err)
	}
	hasJS := false
	for _, a := range assets {
		if strings.Contains(a.URL, "outside") {
			t.Fatal("out of scope")
		}
		if strings.HasSuffix(a.URL, ".js") {
			hasJS = a.Raw["snapshot_raw_url"] != "" && a.Raw["archive_transport"] == "urlscan"
		}
	}
	if !hasJS {
		t.Fatal("archived JS response metadata missing")
	}
}
