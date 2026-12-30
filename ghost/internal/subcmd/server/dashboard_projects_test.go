package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
)

func TestDashboardProjectAndJSIntelWorkspace(t *testing.T) {
	raw, err := templateFS.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	required := []string{
		`data-tab="projects"`, `id="panel-projects"`, `/api/projects`,
		`data-tab="users"`, `id="panel-users"`, `/api/admin/users`, `id="userBody"`,
		`data-tab="jsintel"`, `id="panel-jsintel"`, `/api/js-intel/run`,
		`id="jsIntelTemplate"`, `id="jcKeyJSBox"`, `id="jcHaEBox"`,
		`id="jcJavascriptBox"`, `id="jcJavascriptFilterAll"`, `id="jcJavascriptFilterKey"`,
		`id="jcInlineScriptsBox"`, `id="jcInlineScriptsBody"`, `renderInlineScripts`,
		`id="jcRoutesBox"`, `id="jcRoutesBody"`, `result.javascript`, `result.routes`,
		`url: item.url`, `source: item.source`, `item.depth`, `item.status`, `item.content_type`, `item.body_len`, `item.body_sha256`,
		`item.source_map_url`, `item.endpoint_count`, `item.builtin_matches`, `item.hae_matches`, `item.reference_count`,
		`item.is_key`, `item.key_score`, `item.reasons`, `item.methods`, `item.sources`, `item.rules`, `item.parameters`,
		`kind === 'url'`, `url: 'URL'`, `match.type === 'endpoint'`,
		`/api/hae/status`, `/api/hae/sync`,
		`id="projectCollect"`, `/collect-prep`, `project_id: runProjectID`,
		`id="autoJSMode"`, `auto_js: autoJS`, `auto_js_run_id`, `run.trigger === 'auto_httpx'`,
		`id="autoHistoryMode"`, `auto_history: autoHistory`, `historical_js_run_id`, `run.trigger === 'auto_wayback'`,
		`value="exclude"`, `const excluded = new Set`,
		`function prefillJSSeedsFromProject(projectID)`, `prep.targets.root_domain`, `shouldPrefillJSSeeds(input.value)`,
		`<textarea id="jcSeeds" rows="3" placeholder="https://example.com/&#10;https://app.example.com/"`,
		`id="jcUseAST" type="checkbox" checked`, `id="jcAllowExtJS" type="checkbox" checked`,
		`id="jcMaxInline"`, `max_inline_scripts`,
		`总 JS ${javascriptCounts.total}`, `关键 JS ${keyJSCount}`, `路由 ${routeCount}`,
		`id="jcJobProgress"`, `id="jcJobCancel"`, `id="jcJobRetry"`, `async: true`,
		`/api/js-intel/status`, `/api/js-intel/cancel`, `/api/js-intel/retry`,
		`id="jcDiffBase"`, `id="jcDiffTarget"`, `/js-diff?base=`,
		`id="assetxOutboxStatus"`, `/api/assetx/outbox/status`, `/api/assetx/outbox/flush`, `/api/assetx/outbox/retry`,
		`A visited HTML page is not a discovered route by itself`,
	}
	for _, marker := range required {
		if !strings.Contains(html, marker) {
			t.Errorf("dashboard missing %q", marker)
		}
	}
	if strings.Contains(html, `fetch('/api/active/jscrawl'`) {
		t.Error("dashboard JS intelligence still calls the legacy active endpoint")
	}
	if !strings.Contains(html, `await selectProject(projectState.items[0].id)`) {
		t.Error("projects page does not select the first available project")
	}

	start := strings.Index(html, `<nav class="active-jumpbar"`)
	if start < 0 {
		t.Fatal("active jumpbar not found")
	}
	end := strings.Index(html[start:], `</nav>`)
	if end < 0 {
		t.Fatal("active jumpbar closing tag not found")
	}
	jumpbar := html[start : start+end]
	if strings.Contains(jumpbar, "jscrawl") || strings.Contains(jumpbar, "JS 爬取") {
		t.Error("active jumpbar still exposes the JS crawler")
	}
	if strings.Contains(html, `id="hxToJSCrawl"`) || strings.Contains(html, `id="wmToJSCrawl"`) {
		t.Error("active module cards still contain JS intelligence shortcuts")
	}
	if !strings.Contains(html, `id="jcSeeds" rows="3" placeholder="https://example.com/&#10;https://app.example.com/" style="width:100%; font-family:Consolas,monospace; font-size:12px;"></textarea>`) {
		t.Error("JS seeds must use an empty textarea with the examples only in its placeholder")
	}
}

func TestDashboardJavaScriptSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	raw, err := templateFS.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	start := strings.LastIndex(html, "<script>")
	if start < 0 {
		t.Fatal("dashboard inline script not found")
	}
	start += len("<script>")
	end := strings.Index(html[start:], "</script>")
	if end < 0 {
		t.Fatal("dashboard inline script closing tag not found")
	}
	path := filepath.Join(t.TempDir(), "dashboard.js")
	if err := os.WriteFile(path, []byte(html[start:start+end]), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(node, "--check", path).CombinedOutput(); err != nil {
		t.Fatalf("dashboard JavaScript syntax check failed: %v\n%s", err, output)
	}
}

func TestDashboardInlineScriptsDoNotPanicJSCrawler(t *testing.T) {
	raw, err := templateFS.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(raw)
	}))
	defer target.Close()
	result := jscrawl.Crawl(context.Background(), jscrawl.Config{
		Seeds: []string{target.URL}, MaxDepth: 0, MaxPages: 1, Concurrency: 1,
		SameHostOnly: true, UseAST: true, MaxInlineScripts: 512,
	})
	if len(result.Pages) != 1 || result.Pages[0].Err != "" {
		t.Fatalf("dashboard crawl failed: %+v", result.Pages)
	}
	if len(result.InlineScripts) == 0 {
		t.Fatal("dashboard inline script was not archived")
	}
}
