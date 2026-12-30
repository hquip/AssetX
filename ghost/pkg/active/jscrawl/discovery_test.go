package jscrawl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func discoveryFlag(value bool) *bool { return &value }

func TestJavaScriptEnvironmentSymbolsMicroFrontendsAndDocs(t *testing.T) {
	code := `const env={production:"https://api.example.test/api",dev:"https://dev.example.test/api"};
const client=axios.create({baseURL:env.production});
registerMicroApps([{name:"reports",entry:"//reports.example.test/",activeRule:"/reports"}]);
const docs=SwaggerUIBundle({url:"/v3/api-docs"});`
	matches, items := extractJavaScriptIntelligence("https://www.example.test/app.js", code, true, true)
	if len(matches) == 0 {
		t.Fatal("existing endpoint extraction lost")
	}
	found := map[string]bool{}
	for _, item := range items {
		found[item.Kind+"|"+item.URL+"|"+item.Environment] = true
	}
	for _, key := range []string{"environment|https://api.example.test/api|production", "environment|https://dev.example.test/api|development",
		"api_base|https://api.example.test/api|", "micro_frontend|https://reports.example.test/|", "api_document|https://www.example.test/v3/api-docs|"} {
		if !found[key] {
			t.Errorf("missing discovery: %s (%v)", key, found)
		}
	}
}

func TestCrawlDiscoveredApplicationsDocsScopeCredentialsAndReadOnlyOperations(t *testing.T) {
	var outsideCalls, credentialLeaks, operationCalls atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideCalls.Add(1) }))
	defer outside.Close()
	outsideURL := strings.Replace(outside.URL, "127.0.0.1", "localhost", 1)
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Custom-Secret") != "" {
			credentialLeaks.Add(1)
		}
		if r.Method != "GET" || strings.HasPrefix(r.URL.Path, "/api/users") {
			operationCalls.Add(1)
		}
		switch r.URL.Path {
		case "/", "/subapp/":
			fmt.Fprint(w, `<html><script src="/child.js"></script></html>`)
		case "/child.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/child");`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer secondary.Close()
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Set-Cookie", "session=fixture-private; Path=/")
			fmt.Fprint(w, `<script src="/app.js"></script>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `const env={prod:%q,dev:%q};axios.create({baseURL:env.prod});registerMicroApps([{name:'reports',entry:%q,activeRule:'/reports'}]);`, secondary.URL+"/api", outsideURL+"/private", secondary.URL+"/subapp/")
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"openapi":"3.1.0","info":{"title":"Fixture"},"servers":[{"url":%q}],"paths":{"/users/{id}":{"post":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}}}}}}`, secondary.URL+"/api")
		default:
			http.NotFound(w, r)
		}
	}))
	defer primary.Close()
	cfg := Config{Seeds: []string{primary.URL}, MaxDepth: 2, MaxPages: 60, UseAST: true, SameHostOnly: true,
		DiscoverApplications: discoveryFlag(true), ParseAPIDocs: discoveryFlag(true), FollowDiscovered: discoveryFlag(true), DiscoveryRoots: []string{"127.0.0.1"},
		Headers: map[string]string{"Authorization": "Bearer fixture-private", "X-Custom-Secret": "fixture-secret"}, Cookie: "initial=fixture-private"}
	result := Crawl(context.Background(), cfg)
	if outsideCalls.Load() != 0 || credentialLeaks.Load() != 0 || operationCalls.Load() != 0 {
		t.Fatalf("unexpected requests: outside=%d credentials=%d operations=%d", outsideCalls.Load(), credentialLeaks.Load(), operationCalls.Load())
	}
	seenPages := map[string]bool{}
	for _, page := range result.Pages {
		seenPages[page.URL] = true
	}
	if !seenPages[secondary.URL+"/subapp/"] || !seenPages[secondary.URL+"/child.js"] {
		t.Fatalf("new application did not feed crawl: %v", seenPages)
	}
	if len(result.APIDocuments) != 1 || result.Stats.APIOperationsFound != 1 {
		t.Fatalf("document extraction: %+v", result.APIDocuments)
	}
	var external bool
	for _, item := range result.Discoveries {
		if strings.HasPrefix(item.URL, outsideURL) {
			external = true
			if item.InScope || item.Followed {
				t.Fatal("external discovery promoted into scope")
			}
		}
	}
	if !external {
		t.Fatal("out-of-scope evidence disappeared")
	}
	var route *Route
	for _, item := range result.Routes {
		if strings.Contains(item.Value, "/api/users/{id}") {
			route = item
		}
	}
	if route == nil || strings.Join(route.Methods, ",") != "POST" || !strings.Contains(strings.Join(route.Parameters, ","), "name") {
		t.Fatalf("operation metadata missing: %+v", route)
	}
	count := result.Stats.APIOperationsFound
	finalizeIntelligence(result)
	if result.Stats.APIOperationsFound != count {
		t.Fatal("post-processing is not idempotent")
	}
}

func TestDiscoveredApplicationSurvivesCheckpointWithoutRefetchingSource(t *testing.T) {
	var scripts atomic.Int32
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "application page") }))
	defer secondary.Close()
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scripts.Add(1)
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, `const apiBase=%q;`, secondary.URL)
	}))
	defer primary.Close()
	var checkpoints []PageCheckpoint
	var mu sync.Mutex
	cfg := Config{Seeds: []string{primary.URL + "/app.js"}, UseAST: true, MaxPages: 10, DiscoverApplications: discoveryFlag(true),
		FollowDiscovered: discoveryFlag(false), DiscoveryRoots: []string{"127.0.0.1"}, OnPageCheckpoint: func(item PageCheckpoint) { mu.Lock(); checkpoints = append(checkpoints, item); mu.Unlock() }}
	first := Crawl(context.Background(), cfg)
	if len(first.Discoveries) != 1 {
		t.Fatal("source discovery missing")
	}
	encoded, _ := json.Marshal(checkpoints[0])
	var restored PageCheckpoint
	_ = json.Unmarshal(encoded, &restored)
	cfg.OnPageCheckpoint = nil
	cfg.Resume = &ResumeCheckpoint{Pages: []*Page{restored.Page}}
	cfg.FollowDiscovered = discoveryFlag(true)
	result := Crawl(context.Background(), cfg)
	if scripts.Load() != 1 || len(result.Pages) != 2 || !result.Discoveries[0].Followed {
		t.Fatalf("resume lost discovery or repeated source: calls=%d pages=%d discoveries=%+v", scripts.Load(), len(result.Pages), result.Discoveries)
	}
}

func TestLegacyCrawlDoesNotEnableNewNetworkStages(t *testing.T) {
	var calls atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); fmt.Fprint(w, "home") }))
	defer site.Close()
	_ = Crawl(context.Background(), Config{Seeds: []string{site.URL}})
	if calls.Load() != 1 {
		t.Fatalf("legacy client activated document probes: %d", calls.Load())
	}
}
