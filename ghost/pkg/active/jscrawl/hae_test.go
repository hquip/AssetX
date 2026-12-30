package jscrawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hquip/agent_ai/pkg/hae"
)

func TestCrawlAppliesHaEWithoutExtraRequests(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`Swagger UI Bearer eyJabcdefghij.payload.signature`))
	}))
	defer server.Close()

	result := Crawl(context.Background(), Config{
		Seeds: []string{server.URL}, MaxDepth: 1, MaxPages: 1,
		Concurrency: 1, FollowRedirects: true, HaE: hae.New(),
	})
	if requests != 1 {
		t.Fatalf("HaE caused extra target requests: %d", requests)
	}
	if len(result.Pages) != 1 {
		t.Fatalf("pages=%d", len(result.Pages))
	}
	names := map[string]hae.Match{}
	for _, match := range result.Pages[0].HaEMatches {
		names[match.Name] = match
	}
	if _, ok := names["Swagger UI"]; !ok {
		t.Fatalf("missing Swagger UI match: %+v", result.Pages[0].HaEMatches)
	}
	authorization, ok := names["Authorization Header"]
	if !ok || !authorization.Protected || authorization.MatchedValue != "[受保护的匹配值]" {
		t.Fatalf("authorization match not protected: %+v", authorization)
	}
	if authorization.RawValue() == authorization.MatchedValue {
		t.Fatal("raw protected value was not retained for platform reporting")
	}
}
