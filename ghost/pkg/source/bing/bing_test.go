package bing

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	collectsource "github.com/hquip/agent_ai/pkg/source"
)

func TestSearchExtractsInScopeSubdomainsFromBingPages(t *testing.T) {
	requests := make([]string, 0, 2)
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.RawQuery)
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Query().Get("first") {
		case "1":
			fmt.Fprint(w, `<a href="https://API.Example.Test/v1">api</a>
<a href="https://www.example.test/">www</a>
	<span>api.example.test</span><span>outside.test</span><span>foo.example.test.evil</span>`)
		case "11":
			fmt.Fprint(w, `<span>api.example.test</span>`)
		default:
			fmt.Fprint(w, `<span>dev.example.test</span>`)
		}
	}))
	defer search.Close()

	bingSource := NewBing()
	bingSource.endpoint = search.URL + "/search"
	if err := bingSource.SetConfig(map[string]any{"max_pages": 3, "delay_ms": 0, "retry_delay_ms": 0, "timeout": 2}); err != nil {
		t.Fatal(err)
	}
	assets, err := bingSource.Search(context.Background(), "Example.Test")
	if err != nil {
		t.Fatal(err)
	}
	if len(requests) != 3 || len(assets) != 3 {
		t.Fatalf("requests=%v assets=%+v", requests, assets)
	}
	if assets[0].Host != "api.example.test" || assets[1].Host != "www.example.test" || assets[2].Host != "dev.example.test" {
		t.Fatalf("Bing subdomains=%+v", assets)
	}
	for _, rawQuery := range requests {
		if got := queryValue(t, rawQuery, "q"); got != "site:example.test" {
			t.Fatalf("Bing query=%q", got)
		}
	}
	if queryValue(t, requests[0], "first") != "1" || queryValue(t, requests[1], "first") != "11" || queryValue(t, requests[2], "first") != "21" {
		t.Fatalf("Bing pagination=%v", requests)
	}
}

func TestSearchReturnsAntiBotAndHTTPFailures(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "forbidden", status: http.StatusForbidden, body: "forbidden"},
		{name: "challenge", status: http.StatusOK, body: "<title>Verify you are a human</title>"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				fmt.Fprint(w, test.body)
			}))
			defer search.Close()
			bingSource := NewBing()
			bingSource.endpoint = search.URL
			bingSource.retryDelay = 0
			if _, err := bingSource.Search(context.Background(), "example.test"); err == nil {
				t.Fatalf("Bing %s response was treated as success", test.name)
			}
		})
	}
}

func TestSearchHonorsMaxAssetsWithoutExtraPage(t *testing.T) {
	requests := 0
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		fmt.Fprint(w, `api.example.test www.example.test`)
	}))
	defer search.Close()

	bingSource := NewBing()
	bingSource.endpoint = search.URL
	bingSource.requestDelay = 0
	assets, err := bingSource.Search(context.Background(), "example.test", func(cfg *collectsource.SearchConfig) {
		cfg.MaxAssets = 1
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || requests != 1 {
		t.Fatalf("assets=%+v requests=%d", assets, requests)
	}
}

func queryValue(t *testing.T, rawQuery, key string) string {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, "http://bing.test/?"+rawQuery, nil)
	if err != nil {
		t.Fatal(err)
	}
	return request.URL.Query().Get(key)
}
