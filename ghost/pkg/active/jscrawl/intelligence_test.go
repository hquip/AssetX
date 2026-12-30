package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/hae"
)

func TestDeriveJavaScriptClassificationSourceMapAndScoring(t *testing.T) {
	pages := []*Page{
		{URL: "https://example.test/", Source: "seed", ContentType: "text/html", References: []string{
			"https://cdn.test/app.js?v=7", "https://cdn.test/config.js", "https://cdn.test/module.mjs?x=1",
		}},
		{URL: "https://example.test/second", Source: "html", ContentType: "text/html", References: []string{"https://cdn.test/app.js?v=7"}},
		{URL: "https://cdn.test/app.js?v=7", Source: "katana", ContentType: "text/plain", BodyLen: 100, BodySHA256: "abc",
			Matches: []*Match{{Type: "endpoint", Rule: "api_path", Value: "/api/users"}}},
		{URL: "https://cdn.test/config.js", Source: "html", ContentType: "application/javascript",
			HaEMatches: []hae.Match{{Name: "Swagger UI"}}},
		{URL: "https://cdn.test/module.mjs?x=1", Source: "html", ContentType: "text/plain"},
		{URL: "https://cdn.test/opaque", Source: "js", ContentType: "text/plain"},
	}
	maps := []*SourceMapInfo{{URL: "https://cdn.test/app.js.map"}}

	got := deriveJavaScript(pages, maps)
	if len(got) != 4 {
		t.Fatalf("JavaScript files=%d want 4: %+v", len(got), got)
	}
	byURL := map[string]*JavaScriptFile{}
	for _, file := range got {
		byURL[file.URL] = file
	}
	app := byURL["https://cdn.test/app.js?v=7"]
	if app == nil || app.SourceMapURL != "https://cdn.test/app.js.map" {
		t.Fatalf("query-insensitive source map association failed: %+v", app)
	}
	if app.ReferenceCount != 2 || app.EndpointCount != 1 || app.BuiltinMatches != 1 {
		t.Fatalf("app derived counts=%+v", app)
	}
	if !app.IsKey || app.KeyScore < keyJavaScriptScoreThreshold {
		t.Fatalf("app filename must independently meet key threshold: %+v", app)
	}
	config := byURL["https://cdn.test/config.js"]
	if config == nil || !config.IsKey || config.KeyScore < 45 || config.HaEMatches != 1 {
		t.Fatalf("config/env filename and HaE scoring failed: %+v", config)
	}
	if byURL["https://cdn.test/module.mjs?x=1"] == nil || byURL["https://cdn.test/opaque"] == nil {
		t.Fatalf("mjs/source classification missing: %+v", byURL)
	}

	again := deriveJavaScript(pages, maps)
	if !reflect.DeepEqual(got, again) {
		t.Fatalf("JavaScript derivation is not deterministic:\n%+v\n%+v", got, again)
	}
}

func TestDeriveRoutesMergesProvenanceMethodsAndParameters(t *testing.T) {
	result := &Result{
		Pages: []*Page{
			{URL: "https://example.test/app.js", Matches: []*Match{
				{Type: "endpoint", Rule: "ast_call_arg", Value: "/api/users/:id?expand=1", Method: "POST"},
				{Type: "endpoint", Rule: "api_path", Value: "/api/users/:id?expand=1"},
				{Type: "endpoint", Rule: "route_object", Value: "/dashboard/{section}"},
				{Type: "endpoint", Rule: "route_object", Value: "/api/health"},
				{Type: "endpoint", Rule: "websocket_url", Value: "wss://socket.test/live?token=x"},
			}},
			{URL: "https://example.test/about", ContentType: "text/html"},
		},
		Forms: []*Form{{URL: "https://example.test/login", Action: "https://example.test/session?next=home", Method: "post",
			Inputs: []*FormInput{{Name: "username"}, {Name: "csrf"}}}},
		WebSockets: []string{"wss://socket.test/live?token=x"},
		Endpoints:  []string{"https://example.test/about", "/fallback/{name}", "/api/users/:id?expand=1"},
	}
	routes := deriveRoutes(result)
	byValue := map[string]*Route{}
	for _, route := range routes {
		byValue[route.Value] = route
	}
	api := byValue["/api/users/:id?expand=1"]
	if api == nil || api.Kind != "api" || !reflect.DeepEqual(api.Methods, []string{"POST"}) ||
		!reflect.DeepEqual(api.Parameters, []string{"expand", "id"}) ||
		!reflect.DeepEqual(api.Sources, []string{"https://example.test/app.js"}) {
		t.Fatalf("API route merge failed: %+v", api)
	}
	if got := byValue["/dashboard/{section}"]; got == nil || got.Kind != "spa" || !reflect.DeepEqual(got.Parameters, []string{"section"}) {
		t.Fatalf("SPA classification failed: %+v", got)
	}
	if got := byValue["/api/health"]; got == nil || got.Kind != "api" {
		t.Fatalf("API must outrank route_object SPA classification: %+v", got)
	}
	form := byValue["https://example.test/session?next=home"]
	if form == nil || form.Kind != "form" || !reflect.DeepEqual(form.Methods, []string{"POST"}) ||
		!reflect.DeepEqual(form.Parameters, []string{"csrf", "next", "username"}) {
		t.Fatalf("form attribution failed: %+v", form)
	}
	ws := byValue["wss://socket.test/live?token=x"]
	if ws == nil || ws.Kind != "websocket" || !reflect.DeepEqual(ws.Sources, []string{"https://example.test/app.js"}) {
		t.Fatalf("websocket attribution failed: %+v", ws)
	}
	if byValue["https://example.test/about"] != nil {
		t.Fatalf("ordinary visited HTML URL became a route: %+v", byValue["https://example.test/about"])
	}
	if result.Stats.RoutesFound != 0 {
		t.Fatal("deriveRoutes alone should not mutate result stats")
	}
}

func TestRouteFallbackRegexAndMJSDiscovery(t *testing.T) {
	hits := scanBody(`
		const routes = [{path:"/"}, {route:'/a'}, {to:"/api"}];
		navigate('/go'); router.replace("/v1");
		const css = {pathColor: "/not-a-route"};
		const i18n = {translation: "/also-not-a-route"};
	`)
	got := map[string]string{}
	for _, hit := range hits {
		if hit.Type == "endpoint" {
			got[hit.Value] = hit.Rule
		}
	}
	for _, value := range []string{"/", "/a", "/api", "/go", "/v1"} {
		if got[value] == "" {
			t.Errorf("fallback route regex missed %q: %v", value, got)
		}
	}
	for _, value := range []string{"/not-a-route", "/also-not-a-route"} {
		if got[value] != "" {
			t.Errorf("fallback route regex false positive %q: %v", value, got)
		}
	}

	refs := extractReferences("https://example.test/app.js", `import x from "./chunk.mjs?v=1"; const n='not.mjs outside quotes';`, "application/javascript")
	if !reflect.DeepEqual(refs, []string{"https://example.test/chunk.mjs?v=1"}) {
		t.Fatalf("nested mjs references=%v", refs)
	}

	cfg := Config{Seeds: []string{"https://example.test/"}, SameHostOnly: true, AllowExternalJS: true}
	cfg.Normalize()
	crawler := newCrawler(&cfg)
	for _, allowed := range []string{"https://cdn.test/app.js?v=1", "https://cdn.test/chunk.mjs?hash=2"} {
		if !crawler.shouldFollow(allowed) {
			t.Errorf("external JavaScript should be allowed: %s", allowed)
		}
	}
	for _, blocked := range []string{"https://cdn.test/app.css", "https://cdn.test/data.json", "https://cdn.test/fake.mjs.css"} {
		if crawler.shouldFollow(blocked) {
			t.Errorf("non-JavaScript external resource should be blocked: %s", blocked)
		}
	}
	if got := guessMapURL("https://cdn.test/chunk.mjs?v=3#x"); got != "https://cdn.test/chunk.mjs.map" {
		t.Fatalf("mjs source map URL=%q", got)
	}
}

func TestASTHTTPMethodAttribution(t *testing.T) {
	hits := extractEndpointsAST(`
		fetch("/api/default");
		fetch("/api/create", {method: "POST"});
		axios.delete("/api/item/1");
		router.push("/dashboard");
		request.open("PUT", "/api/item/2");
		window.open("/popup");
	`)
	methods := map[string]string{}
	for _, hit := range hits {
		if hit.Rule == "ast_call_arg" {
			methods[hit.Value] = hit.Method
		}
	}
	want := map[string]string{
		"/api/default": "GET", "/api/create": "POST", "/api/item/1": "DELETE",
		"/dashboard": "", "/api/item/2": "PUT", "/popup": "",
	}
	if !reflect.DeepEqual(methods, want) {
		t.Fatalf("AST methods=%v want=%v", methods, want)
	}
}

func TestCrawlStructuredJavaScriptAndRoutesIntegration(t *testing.T) {
	var serverURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<script type="module" src="/app.mjs?v=7"></script>
				<form action="/session?next=home" method="post"><input name="username"><input name="csrf"></form>`)
		case "/app.mjs":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, `const routes=[{path:"/dashboard/:tab"},{path:"/api/users/{id}"}];
				fetch("/api/users/{id}?expand=1", {method:"PATCH"});
				const socket="wss://socket.example.test/live?token=x";
				//# sourceMappingURL=app.mjs.map // %s`, serverURL)
		case "/app.mjs.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"file":"app.mjs","sources":["src/app.ts"],"sourcesContent":["const x='/api/from-map'"]}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()
	serverURL = srv.URL

	result := Crawl(context.Background(), Config{Seeds: []string{srv.URL + "/"}, MaxDepth: 2, MaxPages: 10,
		Concurrency: 2, SameHostOnly: true, ExtractForms: true, FetchSourceMaps: true, UseAST: true})
	if len(result.JavaScript) != 1 {
		t.Fatalf("JavaScript=%+v", result.JavaScript)
	}
	js := result.JavaScript[0]
	if js.URL != srv.URL+"/app.mjs?v=7" || js.SourceMapURL != srv.URL+"/app.mjs.map" || !js.IsKey || js.EndpointCount == 0 {
		t.Fatalf("structured JavaScript=%+v", js)
	}
	byValue := map[string]*Route{}
	for _, route := range result.Routes {
		byValue[route.Value] = route
	}
	if got := byValue["/api/users/{id}?expand=1"]; got == nil || got.Kind != "api" ||
		!reflect.DeepEqual(got.Methods, []string{"PATCH"}) || !reflect.DeepEqual(got.Parameters, []string{"expand", "id"}) {
		t.Fatalf("integrated API route=%+v", got)
	}
	if got := byValue["/dashboard/:tab"]; got == nil || got.Kind != "spa" || !reflect.DeepEqual(got.Parameters, []string{"tab"}) {
		t.Fatalf("integrated SPA route=%+v", got)
	}
	if got := byValue[srv.URL+"/session?next=home"]; got == nil || got.Kind != "form" ||
		!reflect.DeepEqual(got.Methods, []string{"POST"}) {
		t.Fatalf("integrated form route=%+v", got)
	}
	if got := byValue["wss://socket.example.test/live?token=x"]; got == nil || got.Kind != "websocket" || len(got.Sources) != 1 {
		t.Fatalf("integrated websocket route=%+v", got)
	}
	if result.Stats.RoutesFound != len(result.Routes) || result.Stats.RoutesFound == 0 {
		t.Fatalf("route stats=%d routes=%d", result.Stats.RoutesFound, len(result.Routes))
	}
	for _, route := range result.Routes {
		if strings.TrimSpace(route.Value) == srv.URL+"/" {
			t.Fatalf("ordinary visited seed was classified as route: %+v", route)
		}
	}
}
