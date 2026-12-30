package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/hae"
)

func TestInlineScriptType(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"", "classic", true},
		{"text/javascript", "classic", true},
		{"module", "module", true},
		{"application/x-javascript", "application/x-javascript", true},
		{"application/ld+json", "", false},
		{"importmap", "", false},
	}
	for _, tc := range cases {
		got, ok := inlineScriptType(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("inlineScriptType(%q)=(%q,%v), want (%q,%v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCrawlInlineScriptsAreSeparateAndScanned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/external.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/external")`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		html := `<script type="application/ld+json">{"apiKey":"should-not-count"}</script>
		<script>const endpoint = "/api/inline"; const key = "AKIAIOSFODNN7EXAMPLE";</script>
		<script type="module">fetch(` + "`/api/module/${id}`" + `);</script>
		<script src="/external.js"></script>`
		fmt.Fprint(w, html)
	}))
	defer srv.Close()

	result := Crawl(context.Background(), Config{
		Seeds: []string{srv.URL + "/"}, MaxDepth: 1, MaxPages: 5,
		Concurrency: 1, SameHostOnly: true, UseAST: true,
	})
	if len(result.InlineScripts) != 2 {
		t.Fatalf("inline scripts=%d, want 2: %+v", len(result.InlineScripts), result.InlineScripts)
	}
	if result.Stats.InlineScriptsFound != 2 {
		t.Fatalf("inline script stats=%d, want 2", result.Stats.InlineScriptsFound)
	}
	if result.InlineScripts[0].Index != 0 || result.InlineScripts[1].Index != 1 {
		t.Fatalf("inline indexes are not stable: %+v", result.InlineScripts)
	}
	key := false
	for _, script := range result.InlineScripts {
		if script.IsKey && script.BuiltinMatches > 0 {
			key = true
		}
		if script.BodyLen == 0 || len(script.BodySHA256) != 64 {
			t.Errorf("inline body metadata incomplete: %+v", script)
		}
	}
	if !key {
		t.Fatalf("secret-bearing inline script was not marked key: %+v", result.InlineScripts)
	}
	for _, endpoint := range result.Endpoints {
		if strings.Contains(endpoint, "should-not-count") {
			t.Fatalf("JSON-LD data script was scanned as executable content: %v", endpoint)
		}
	}
	if !containsString(result.Endpoints, "/api/inline") || !containsString(result.Endpoints, "/api/module/{var}") {
		t.Fatalf("inline endpoints missing: %v", result.Endpoints)
	}
	if len(result.Pages) != 2 {
		t.Fatalf("expected root and external JS pages, got %d", len(result.Pages))
	}
}

func TestInlineScriptsUseHTMLBodySniffWhenContentTypeMissing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<!doctype html><html><script>fetch("/api/body-sniff")</script></html>`)
	}))
	defer server.Close()
	result := Crawl(context.Background(), Config{Seeds: []string{server.URL}, MaxDepth: 0, MaxPages: 1, Concurrency: 1})
	if len(result.InlineScripts) != 1 || !containsString(result.Endpoints, "/api/body-sniff") {
		t.Fatalf("body-sniff inline extraction failed: %+v endpoints=%v", result.InlineScripts, result.Endpoints)
	}
}

func TestInlineScriptLimitIsEnforced(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<script>fetch("/api/one")</script><script>fetch("/api/two")</script><script>fetch("/api/three")</script>`)
	}))
	defer server.Close()
	result := Crawl(context.Background(), Config{Seeds: []string{server.URL}, MaxDepth: 0, MaxPages: 1, Concurrency: 1, MaxInlineScripts: 2})
	if len(result.InlineScripts) != 2 || result.Stats.InlineScriptsFound != 2 {
		t.Fatalf("inline limit ignored: count=%d stats=%d", len(result.InlineScripts), result.Stats.InlineScriptsFound)
	}
}

func TestInlineScriptsContributeHaEMatches(t *testing.T) {
	engine := hae.New()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<script>const marker = "Swagger UI";</script>`)
	}))
	defer server.Close()
	result := Crawl(context.Background(), Config{Seeds: []string{server.URL}, MaxPages: 1, MaxDepth: 0, Concurrency: 1, HaE: engine})
	if len(result.InlineScripts) != 1 || result.InlineScripts[0].HaEMatches == 0 {
		t.Fatalf("inline HaE metadata missing: %+v", result.InlineScripts)
	}
	if len(result.Pages) != 1 || len(result.Pages[0].HaEMatches) == 0 {
		t.Fatalf("inline HaE matches were not merged into page: %+v", result.Pages)
	}
}

func TestExtractGraphQLOperations(t *testing.T) {
	src := "const first = `query GetUser($id: ID!) { user(id: $id) { id } }`;" +
		` const second = "mutation SaveUser { saveUser { ok } }";` +
		` const anonymous = "query { health }";`
	hits := extractGraphQLOperations(src)
	if len(hits) != 2 {
		t.Fatalf("GraphQL operation count=%d, hits=%+v", len(hits), hits)
	}
	for _, hit := range hits {
		if hit.Type != "endpoint" || hit.Rule != "graphql_operation" || hit.Method != "POST" || !strings.HasPrefix(hit.Value, "graphql:") {
			t.Fatalf("unexpected GraphQL hit: %+v", hit)
		}
	}
	result := &Result{Pages: []*Page{{URL: "https://example.test/app.js", Matches: hits}}}
	routes := deriveRoutes(result)
	if len(routes) != 2 {
		t.Fatalf("GraphQL routes=%+v", routes)
	}
	for _, route := range routes {
		if route.Kind != "api" || len(route.Methods) != 1 || route.Methods[0] != "POST" {
			t.Fatalf("GraphQL route metadata=%+v", route)
		}
	}
}

func TestInlineScriptsSurviveResume(t *testing.T) {
	page := &Page{URL: "https://example.test/", Source: "seed", Status: 200, ContentType: "text/html"}
	inline := &InlineScript{PageURL: page.URL, Index: 0, Type: "classic", BodyLen: 12, BodySHA256: strings.Repeat("a", 64), IsKey: true}
	result := Crawl(context.Background(), Config{
		Seeds: []string{page.URL}, MaxDepth: 0, MaxPages: 1,
		Resume: &ResumeCheckpoint{Pages: []*Page{page}, InlineScripts: []*InlineScript{inline}},
	})
	if len(result.InlineScripts) != 1 || result.InlineScripts[0].BodySHA256 != inline.BodySHA256 {
		t.Fatalf("resume lost inline metadata: %+v", result.InlineScripts)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
