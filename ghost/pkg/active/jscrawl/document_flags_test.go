package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestDocumentFlagFollowsCustomSwaggerConfigWithoutApplicationExpansion(t *testing.T) {
	var appCalls atomic.Int32
	application := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { appCalls.Add(1) }))
	defer application.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/initializer.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `SwaggerUIBundle({urls:[{name:'business',url:'/custom-spec.json'}]});const apiBase=%q;`, application.URL)
		case "/custom-spec.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"openapi":"3.1.0","servers":[{"url":%q}],"paths":{"/users":{"get":{}}}}`, application.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	result := Crawl(context.Background(), Config{Seeds: []string{site.URL + "/initializer.js"}, MaxPages: 20,
		ParseAPIDocs: discoveryFlag(true), FollowDiscovered: discoveryFlag(false), DiscoverApplications: discoveryFlag(false), DiscoveryRoots: []string{"127.0.0.1"}})
	if len(result.APIDocuments) != 1 || appCalls.Load() != 0 {
		t.Fatalf("independent flags: docs=%d application requests=%d", len(result.APIDocuments), appCalls.Load())
	}
	for _, item := range result.Discoveries {
		if item.Kind == "api_base" {
			t.Fatal("application discovery flag ignored")
		}
	}
}
