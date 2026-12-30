package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/hae"
)

const assetXTestRules = `rules:
  - group: Sensitive Information
    rule:
      - name: API Token
        loaded: true
        f_regex: '(zqxvproof-[a-z]+)'
        s_regex: ''
        format: '{1}'
        color: red
        scope: response body
        engine: dfa
        sensitive: true
`

type assetXReportBody struct {
	Source  string            `json:"source"`
	Matches []hae.ReportMatch `json:"matches"`
}

func newTestHaERuntime(t *testing.T, platformURL string) *haeRuntime {
	t.Helper()
	engine := hae.New()
	client, err := hae.NewPlatformClient(engine, hae.PlatformConfig{
		URL:          platformURL,
		Token:        "assetx-test-token",
		Source:       "ghost",
		RuleCache:    t.TempDir() + "/rules.yml",
		SyncInterval: time.Hour,
		HTTPTimeout:  time.Second,
		MatchBatch:   100,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &haeRuntime{engine: engine, platform: client}
}

func TestHaEPlatformSyncCrawlAndReport(t *testing.T) {
	var manifestCalls atomic.Int32
	var exportCalls atomic.Int32
	var reportMu sync.Mutex
	var reports []assetXReportBody
	assetX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer assetx-test-token" {
			t.Errorf("authorization=%q", got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			manifestCalls.Add(1)
			checksum := testRuleChecksum(assetXTestRules)
			_ = json.NewEncoder(w).Encode(hae.RuleManifest{
				Version: "assetx-v1", Checksum: checksum,
				ContentChecksum: "sha256:" + strings.ToUpper(checksum), Count: 1,
			})
		case "/api/v1/rules/export":
			exportCalls.Add(1)
			if got := r.URL.Query().Get("format"); got != "hae-yaml" {
				t.Errorf("export format=%q", got)
			}
			_, _ = w.Write([]byte(assetXTestRules))
		case "/api/v1/rule-matches":
			var body assetXReportBody
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode report: %v", err)
				http.Error(w, "bad report", http.StatusBadRequest)
				return
			}
			reportMu.Lock()
			reports = append(reports, body)
			reportMu.Unlock()
			_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(body.Matches), Total: len(body.Matches)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer assetX.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><script src="/app.js"></script>zqxvproof-htmlonly</html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`window.proof = "zqxvproof-jsonly";`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	srv := &server{ruleRuntime: newTestHaERuntime(t, assetX.URL)}
	cfg := jscrawl.Config{
		Seeds: []string{target.URL}, MaxDepth: 2, MaxPages: 2,
		Concurrency: 1, Timeout: time.Second, SameHostOnly: true,
		FollowRedirects: true,
	}
	srv.prepareHaECrawl(context.Background(), &cfg)
	if cfg.HaE != srv.ruleRuntime.engine {
		t.Fatal("crawl did not receive the shared HaE engine")
	}
	if manifestCalls.Load() != 1 || exportCalls.Load() != 1 {
		t.Fatalf("sync calls: manifest=%d export=%d", manifestCalls.Load(), exportCalls.Load())
	}
	if got := cfg.HaE.Stats(); got.Version != "assetx-v1" || got.Loaded != 1 {
		t.Fatalf("remote rules not active: %+v", got)
	}

	result := jscrawl.Crawl(context.Background(), cfg)
	if len(result.Pages) != 2 {
		t.Fatalf("pages=%d want html and js; result=%+v", len(result.Pages), result)
	}
	rawValues := map[string]bool{}
	for _, page := range result.Pages {
		if len(page.HaEMatches) != 1 {
			t.Fatalf("page %s matches=%+v", page.URL, page.HaEMatches)
		}
		match := page.HaEMatches[0]
		if !match.Protected || match.MatchedValue != "[受保护的匹配值]" {
			t.Fatalf("unprotected JSON match on %s: %+v", page.URL, match)
		}
		rawValues[match.RawValue()] = true
	}
	for _, value := range []string{"zqxvproof-htmlonly", "zqxvproof-jsonly"} {
		if !rawValues[value] {
			t.Fatalf("missing raw in-memory value %q: %v", value, rawValues)
		}
	}
	publicJSON, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for value := range rawValues {
		if strings.Contains(string(publicJSON), value) {
			t.Fatalf("protected value %q leaked in crawl JSON: %s", value, publicJSON)
		}
	}
	if !strings.Contains(string(publicJSON), "[受保护的匹配值]") {
		t.Fatalf("masked match missing from crawl JSON: %s", publicJSON)
	}

	callerMetadata := map[string]any{"entrypoint": "js-intel", "ghost_project_id": 17}
	summary := srv.reportHaECrawl(result, callerMetadata)
	if !summary.Enabled || summary.Matched != 2 || summary.Reported != 2 || summary.Inserted != 2 || summary.Error != "" {
		t.Fatalf("report summary=%+v", summary)
	}
	if _, mutated := callerMetadata["collector"]; mutated {
		t.Fatal("reporting mutated caller metadata")
	}

	reportMu.Lock()
	defer reportMu.Unlock()
	if len(reports) != 1 {
		t.Fatalf("report requests=%d want a single flattened submission", len(reports))
	}
	wantHost := strings.ToLower(mustParseURL(t, target.URL).Hostname())
	reportedRaw := map[string]bool{}
	for _, body := range reports {
		if body.Source != "ghost" || len(body.Matches) != 2 {
			t.Fatalf("report body=%+v", body)
		}
		for _, match := range body.Matches {
			reportedRaw[match.MatchedValue] = true
			if match.Host != wantHost || !strings.HasPrefix(match.URL, target.URL) || match.Scope != "response body" {
				t.Fatalf("report target fields=%+v", match)
			}
			if match.RuleKey == "" || match.Group != "Sensitive Information" || match.Name != "API Token" {
				t.Fatalf("report rule identity=%+v", match)
			}
			if match.ObservedAt.IsZero() || time.Since(match.ObservedAt) > time.Minute {
				t.Fatalf("observed_at=%v", match.ObservedAt)
			}
			if match.Metadata["collector"] != "ghost-jscrawl" || match.Metadata["entrypoint"] != "js-intel" || match.Metadata["ghost_project_id"] != float64(17) {
				t.Fatalf("metadata=%+v", match.Metadata)
			}
			if match.Context["status"] != float64(http.StatusOK) || match.Context["content_type"] == "" || match.Context["body_length"] == float64(0) {
				t.Fatalf("context=%+v", match.Context)
			}
			if source := match.Context["page_source"]; source != "seed" && source != "html" {
				t.Fatalf("page_source=%v context=%+v", source, match.Context)
			}
		}
	}
	for value := range rawValues {
		if !reportedRaw[value] {
			t.Fatalf("AssetX did not receive raw protected value %q: %v", value, reportedRaw)
		}
	}
}

func TestHaEStatusAndSyncHandlers(t *testing.T) {
	var failManifest atomic.Bool
	var exports atomic.Int32
	assetX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			if failManifest.Load() {
				http.Error(w, "manifest unavailable", http.StatusServiceUnavailable)
				return
			}
			checksum := testRuleChecksum(assetXTestRules)
			_ = json.NewEncoder(w).Encode(hae.RuleManifest{
				Version: "api-v1", Checksum: checksum, ContentChecksum: checksum, Count: 1,
			})
		case "/api/v1/rules/export":
			exports.Add(1)
			_, _ = w.Write([]byte(assetXTestRules))
		default:
			http.NotFound(w, r)
		}
	}))
	defer assetX.Close()

	srv := &server{ruleRuntime: newTestHaERuntime(t, assetX.URL)}
	mux := http.NewServeMux()
	srv.registerHaERoutes(mux)

	response := serveHaERequest(mux, http.MethodGet, "/api/hae/status")
	if response.Code != http.StatusOK {
		t.Fatalf("initial status=%d body=%s", response.Code, response.Body.String())
	}
	var initial struct {
		Engine   hae.Stats          `json:"engine"`
		Platform hae.PlatformStatus `json:"platform"`
	}
	decodeHaEResponse(t, response, &initial)
	if !initial.Platform.Enabled || initial.Engine.Loaded == 0 || !initial.Platform.LastSync.IsZero() {
		t.Fatalf("initial status body=%+v", initial)
	}

	response = serveHaERequest(mux, http.MethodPost, "/api/hae/sync")
	if response.Code != http.StatusOK || exports.Load() != 1 {
		t.Fatalf("sync status=%d exports=%d body=%s", response.Code, exports.Load(), response.Body.String())
	}
	var synced struct {
		Engine   hae.Stats          `json:"engine"`
		Platform hae.PlatformStatus `json:"platform"`
	}
	decodeHaEResponse(t, response, &synced)
	if synced.Engine.Version != "api-v1" || synced.Platform.RuleVersion != "api-v1" || synced.Platform.LastSync.IsZero() || synced.Platform.LastSyncAttempt.IsZero() || synced.Platform.LastError != "" {
		t.Fatalf("synced status=%+v", synced)
	}

	failManifest.Store(true)
	response = serveHaERequest(mux, http.MethodPost, "/api/hae/sync")
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "AssetX HTTP 503") {
		t.Fatalf("failed sync status=%d body=%s", response.Code, response.Body.String())
	}
	response = serveHaERequest(mux, http.MethodGet, "/api/hae/status")
	var failed struct {
		Engine   hae.Stats          `json:"engine"`
		Platform hae.PlatformStatus `json:"platform"`
	}
	decodeHaEResponse(t, response, &failed)
	if response.Code != http.StatusOK || !strings.Contains(failed.Platform.LastError, "AssetX HTTP 503") || failed.Platform.SyncFailures != 1 || failed.Platform.NextSyncAttempt.IsZero() {
		t.Fatalf("failed status=%d payload=%+v", response.Code, failed)
	}
	if failed.Engine.Version != "api-v1" || failed.Engine.Loaded != 1 {
		t.Fatalf("failed sync discarded current rules: %+v", failed.Engine)
	}

	if response = serveHaERequest(mux, http.MethodPost, "/api/hae/status"); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status method=%d", response.Code)
	}
	if response = serveHaERequest(mux, http.MethodGet, "/api/hae/sync"); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("sync method=%d", response.Code)
	}
	if response = serveHaERequest((&server{}).haeMux(), http.MethodGet, "/api/hae/status"); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable runtime status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHaEReportFlattensPagesBeforeClientBatching(t *testing.T) {
	var reportMu sync.Mutex
	var batchSizes []int
	var reportedURLs []string
	assetX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/rule-matches" {
			http.NotFound(w, r)
			return
		}
		var body assetXReportBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reportMu.Lock()
		batchSizes = append(batchSizes, len(body.Matches))
		for _, match := range body.Matches {
			reportedURLs = append(reportedURLs, match.URL)
		}
		reportMu.Unlock()
		_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(body.Matches), Total: len(body.Matches)})
	}))
	defer assetX.Close()

	engine := hae.New()
	platform, err := hae.NewPlatformClient(engine, hae.PlatformConfig{
		URL: assetX.URL, Token: "token", Source: "ghost", HTTPTimeout: time.Second, MatchBatch: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{ruleRuntime: &haeRuntime{engine: engine, platform: platform}}
	result := &jscrawl.Result{}
	for i := 0; i < 5; i++ {
		pageURL := "https://batch.example/static/" + string(rune('a'+i)) + ".js"
		result.Pages = append(result.Pages, &jscrawl.Page{
			URL: pageURL, Source: "html", Status: http.StatusOK, ContentType: "application/javascript", BodyLen: 1,
			HaEMatches: []hae.Match{{RuleKey: "rule", Group: "Test", Name: "Marker", Scope: "response body", MatchedValue: "hit"}},
		})
	}
	summary := srv.reportHaECrawl(result, map[string]any{"entrypoint": "batch-test"})
	if summary.Matched != 5 || summary.Reported != 5 || summary.Inserted != 5 || summary.Error != "" {
		t.Fatalf("summary=%+v", summary)
	}
	reportMu.Lock()
	defer reportMu.Unlock()
	if len(batchSizes) != 3 || batchSizes[0] != 2 || batchSizes[1] != 2 || batchSizes[2] != 1 {
		t.Fatalf("batch sizes=%v want [2 2 1]", batchSizes)
	}
	if len(reportedURLs) != 5 {
		t.Fatalf("reported URLs=%v", reportedURLs)
	}
}

func TestHaEUnconfiguredUsesBundledRulesWithoutReporting(t *testing.T) {
	engine := hae.New()
	platform, err := hae.NewPlatformClient(engine, hae.PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{ruleRuntime: &haeRuntime{engine: engine, platform: platform}}
	cfg := jscrawl.Config{}
	srv.prepareHaECrawl(context.Background(), &cfg)
	if cfg.HaE != engine || cfg.HaE.Stats().Version != "bundled" {
		t.Fatalf("bundled engine not attached: %+v", cfg.HaE)
	}

	matches := engine.Apply(hae.Message{ResponseBody: "Swagger UI"})
	if len(matches) == 0 {
		t.Fatal("bundled rules did not match Swagger UI")
	}
	result := &jscrawl.Result{Pages: []*jscrawl.Page{{
		URL: "https://offline.example/app.js", Source: "js", Status: http.StatusOK,
		ContentType: "application/javascript", BodyLen: 10, HaEMatches: matches,
	}}}
	summary := srv.reportHaECrawl(result, map[string]any{"entrypoint": "offline"})
	if summary.Enabled || summary.Matched != len(matches) || summary.Reported != 0 || summary.Inserted != 0 || summary.Error != "" {
		t.Fatalf("unconfigured report summary=%+v", summary)
	}

	mux := srv.haeMux()
	response := serveHaERequest(mux, http.MethodGet, "/api/hae/status")
	var status struct {
		Engine   hae.Stats          `json:"engine"`
		Platform hae.PlatformStatus `json:"platform"`
	}
	decodeHaEResponse(t, response, &status)
	if response.Code != http.StatusOK || status.Platform.Enabled || status.Engine.Version != "bundled" {
		t.Fatalf("offline status=%d payload=%+v", response.Code, status)
	}
	response = serveHaERequest(mux, http.MethodPost, "/api/hae/sync")
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("offline sync=%d body=%s", response.Code, response.Body.String())
	}
}

func (s *server) haeMux() *http.ServeMux {
	mux := http.NewServeMux()
	s.registerHaERoutes(mux)
	return mux
}

func serveHaERequest(handler http.Handler, method, path string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeHaEResponse(t *testing.T, response *httptest.ResponseRecorder, output any) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), output); err != nil {
		t.Fatalf("decode status=%d body=%s: %v", response.Code, response.Body.String(), err)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func testRuleChecksum(rules string) string {
	sum := sha256.Sum256([]byte(rules))
	return hex.EncodeToString(sum[:])
}
