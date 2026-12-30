package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

func TestHistoricalJSReportBoundsOversizedMatch(t *testing.T) {
	value := strings.Repeat("x\x00", core.MaxJSFindingValueBytes/2+10)
	page := &jscrawl.Page{URL: "https://example.test/app.js", Historical: true, HaEMatches: []hae.Match{{RuleKey: "fixture", MatchedValue: value}}}
	reports := reportMatchesForPage(page, time.Now(), nil)
	if len(reports) != 1 || len(reports[0].MatchedValue) > core.MaxJSFindingValueBytes || strings.ContainsRune(reports[0].MatchedValue, 0) || !strings.Contains(reports[0].MatchedValue, "[truncated:") {
		t.Fatal("rule report did not apply 10 MiB limit after NUL escaping")
	}
	if page.HaEMatches[0].MatchedValue != value {
		t.Fatal("reporting modified original evidence")
	}
}

func historicalDeliveryFixture(t *testing.T) (preparedJSIntelRun, core.ProjectJSRun, *atomic.Int32) {
	logicalHits := &atomic.Int32{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logicalHits.Add(1)
		http.Error(w, "unexpected live request", 500)
	}))
	t.Cleanup(origin.Close)
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, `const apiBase=%q;fetch('/api/history',{method:'POST'});const routes=[{path:'/admin/:id'},{path:'/excluded/path'}]; // Swagger UI`, origin.URL+"/hidden/")
	}))
	t.Cleanup(archive.Close)
	project, err := core.CreateProject("History delivery fixture", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "exclude", Value: "/excluded"}); err != nil {
		t.Fatal(err)
	}
	feature := true
	body := jsIntelRunRequest{ProjectID: project.ID, Name: "Historical delivery", jscrawlReq: jscrawlReq{
		Seeds: []string{origin.URL + "/static/old.js"}, Concurrency: 1, TimeoutSec: 2, DiscoverApplications: &feature,
		HistoricalSnapshots: []jscrawl.HistoricalSnapshot{{URL: origin.URL + "/static/old.js", SnapshotURL: archive.URL, StatusCode: 200,
			MIMEType: "application/javascript", ArchivedAt: "2024-01-02T00:00:00Z", Digest: "fixture-digest"}},
	}}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: prepared.name, Seeds: prepared.seedsJSON, Config: prepared.storedConfig, Status: "queued", SourceRunID: "history-parent-fixture", Trigger: autoHistoricalJSTrigger})
	if err != nil {
		t.Fatal(err)
	}
	return prepared, run, logicalHits
}

func TestHistoricalJSDeliversDurablePathsEntriesAndArchiveProvenanceToX(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, logicalHits := historicalDeliveryFixture(t)
	var mutex sync.Mutex
	var requests []hae.IngestRequest
	var reports []hae.ReportMatch
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/ingest":
			stored, err := core.GetProjectJSRun(run.ProjectID, run.ID)
			if err != nil || !strings.Contains(stored.Result, "fixture-digest") {
				t.Errorf("publish preceded durable result: %v", err)
			}
			var request hae.IngestRequest
			_ = json.NewDecoder(r.Body).Decode(&request)
			mutex.Lock()
			requests = append(requests, request)
			mutex.Unlock()
			_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(request.Assets), Total: len(request.Assets), TaskID: 42})
		case "/api/v1/rule-matches":
			var body struct {
				Matches []hae.ReportMatch `json:"matches"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mutex.Lock()
			reports = append(reports, body.Matches...)
			mutex.Unlock()
			_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(body.Matches), Total: len(body.Matches)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "history-fixture-token")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	execution, err := srv.executeJSIntelRun(ctx, run, prepared)
	if err != nil || execution.Run.Status != "done" || execution.AssetXIngest.Queued || execution.AssetXIngest.TaskID != 42 || execution.AssetXIngest.Inserted < 4 {
		t.Fatalf("history delivery failed: %+v %v", execution.AssetXIngest, err)
	}
	if logicalHits.Load() != 0 {
		t.Fatal("historical delivery executed a live request")
	}
	mutex.Lock()
	defer mutex.Unlock()
	var receipt bool
	seen := map[string]bool{}
	for _, request := range requests {
		if request.Task == nil || !strings.HasPrefix(request.Task.ExtID, "ghost-js-") {
			t.Fatal("delivery lost namespaced JS identity")
		}
		raw := request.Task.Raw.(map[string]any)
		if raw["historical"] != true || raw["analysis_mode"] != "archive" {
			t.Fatal("task history marker missing")
		}
		receipt = receipt || raw["delivery_status"] == "delivered"
		for _, asset := range request.Assets {
			if asset.Type != "other" || asset.StatusCode != 0 || asset.LastSeen != "2024-01-02T00:00:00Z" || strings.Contains(asset.URL, "/excluded") {
				t.Fatalf("invalid historical asset: %+v", asset)
			}
			seen[asset.URL] = true
		}
	}
	if !receipt || len(seen) < 4 || len(reports) == 0 {
		t.Fatalf("paths/receipt/rule reports missing: paths=%d receipt=%v reports=%d", len(seen), receipt, len(reports))
	}
	// Optional export contains only this test's local synthetic observations.
	if fixturePath := os.Getenv("GHOST_HISTORY_FIXTURE_PATH"); fixturePath != "" {
		fixture, err := json.Marshal(map[string]any{"requests": requests, "reports": reports})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fixturePath, fixture, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, report := range reports {
		if report.Context["historical"] != true || report.Metadata["historical"] != true || report.ObservedAt.Format(time.RFC3339) != "2024-01-02T00:00:00Z" {
			t.Fatal("rule report lost archive provenance")
		}
	}
}

func TestHistoricalJSPermissionFailureStillDeliversSuccessfulResults(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, logicalHits := historicalDeliveryFixture(t)
	var blockedHits atomic.Int32
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer blocked.Close()
	prepared.body.HistoricalSnapshots = append(prepared.body.HistoricalSnapshots, jscrawl.HistoricalSnapshot{URL: prepared.seeds[0] + "?blocked=1", SnapshotURL: blocked.URL, Provider: "urlscan"})
	var delivered atomic.Bool
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ingest" {
			_ = json.NewEncoder(w).Encode(hae.ReportResult{})
			return
		}
		var body hae.IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw := body.Task.Raw.(map[string]any)
		summary := raw["archive_failure_summary"].(map[string]any)
		if summary["permission"] != float64(1) || raw["archive_retryable"] != false || raw["execution_status"] != "failed" {
			t.Errorf("wrong archive failure metadata: %+v", raw)
		}
		if raw["delivery_status"] == "delivered" && raw["delivery_accepted"].(float64) > 0 {
			delivered.Store(true)
		}
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(body.Assets), Total: len(body.Assets), TaskID: 42})
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "history-fixture-token")
	execution, err := srv.executeJSIntelRun(context.Background(), run, prepared)
	if err != nil || execution.Run.Status != "failed" || !strings.Contains(execution.Run.Error, "access denied") || execution.AssetXIngest.Inserted == 0 || !delivered.Load() {
		t.Fatalf("successful partial results lost: %+v err=%v delivered=%v", execution, err, delivered.Load())
	}
	if blockedHits.Load() != 1 || logicalHits.Load() != 0 {
		t.Fatal("permission failure retried or live site accessed")
	}
}

func TestHistoricalJSPushQueuesOfflineAndReplaysWithProvenance(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, _ := historicalDeliveryFixture(t)
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	srv := newAssetXOutboxTestServer(t, closedURL, "history-fixture-token")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	execution, err := srv.executeJSIntelRun(ctx, run, prepared)
	if err != nil || !execution.AssetXIngest.Queued || execution.AssetXIngest.OutboxID == 0 || execution.Run.Status != "done" {
		t.Fatalf("offline history not preserved/queued: %+v %v", execution.AssetXIngest, err)
	}
	var delivered atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ingest" {
			var request hae.IngestRequest
			_ = json.NewDecoder(r.Body).Decode(&request)
			for _, asset := range request.Assets {
				if asset.Type != "other" || asset.Extra.(map[string]any)["historical"] != true {
					t.Error("replay changed archive payload")
				}
				delivered.Add(1)
			}
			_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(request.Assets), Total: len(request.Assets)})
		} else {
			_ = json.NewEncoder(w).Encode(hae.ReportResult{})
		}
	}))
	defer receiver.Close()
	replacement := newAssetXOutboxTestServer(t, receiver.URL, "history-fixture-token")
	srv.ruleRuntime.platform = replacement.ruleRuntime.platform
	summary, err := srv.flushAssetXOutbox(ctx)
	if err != nil || summary.Delivered < 1 || delivered.Load() < 4 {
		t.Fatalf("replay failed: %+v assets=%d %v", summary, delivered.Load(), err)
	}
	stored, err := core.GetProjectJSRun(run.ProjectID, run.ID)
	if err != nil || !strings.Contains(stored.Result, "fixture-digest") {
		t.Fatalf("offline local result lost: %v", err)
	}
}

func TestHistoricalJSDoesNotPublishBeforeResultCanBeSaved(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, _ := historicalDeliveryFixture(t)
	db, err := sql.Open("sqlite", core.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER refuse_history_save BEFORE INSERT ON project_js_run_payloads BEGIN SELECT RAISE(ABORT,'fixture save refused'); END`); err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ingest" {
			posts.Add(1)
		}
		http.NotFound(w, r)
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "history-fixture-token")
	_, err = srv.executeJSIntelRun(context.Background(), run, prepared)
	if err == nil || posts.Load() != 0 {
		t.Fatalf("unsaved result was published: posts=%d err=%v", posts.Load(), err)
	}
}

func TestHistoricalJSPushSavedResultDoesNotRecollectOrReportProtectedMasks(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, logicalHits := historicalDeliveryFixture(t)
	collector := &server{dbReady: true, cfg: &config.Config{}}
	execution, err := collector.executeJSIntelRun(context.Background(), run, prepared)
	if err != nil {
		t.Fatal(err)
	}
	result := execution.Result
	result.Pages[0].HaEMatches = []hae.Match{{Name: "Protected", RuleKey: "fixture-protected", MatchedValue: "[protected mask]", Protected: true}, {Name: "Public", RuleKey: "fixture-public", MatchedValue: "public fixture"}}
	payload, _ := json.Marshal(result)
	stored := execution.Run
	stored.Result = string(payload)
	stored, err = core.SaveProjectJSRun(stored)
	if err != nil {
		t.Fatal(err)
	}
	var ingests, reported atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ingest" {
			var body hae.IngestRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			ingests.Add(int32(len(body.Assets)))
			_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(body.Assets), Total: len(body.Assets)})
		} else if r.URL.Path == "/api/v1/rule-matches" {
			var body struct {
				Matches []hae.ReportMatch `json:"matches"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, match := range body.Matches {
				if match.RuleKey != "fixture-public" {
					t.Error("protected mask replayed as a finding")
				}
				reported.Add(1)
			}
			_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(body.Matches), Total: len(body.Matches)})
		} else {
			http.NotFound(w, r)
		}
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "history-fixture-token")
	response := httptest.NewRecorder()
	srv.handleSavedJSPush(response, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/js-intel/push-saved?project_id=%d&run_id=%d", run.ProjectID, run.ID), nil))
	if response.Code != 202 || ingests.Load() != 0 || reported.Load() != 0 {
		t.Fatal("historical replay did not return before delivery")
	}
	if _, err := srv.flushAssetXOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ingests.Load() < 4 || reported.Load() != 1 || logicalHits.Load() != 0 {
		t.Fatalf("saved replay failed: %d assets=%d reports=%d", response.Code, ingests.Load(), reported.Load())
	}
	after, err := core.GetProjectJSRun(run.ProjectID, run.ID)
	if err != nil || after.Result != stored.Result {
		t.Fatal("saved replay changed existing results")
	}
	if _, err := core.AddProjectScope(run.ProjectID, core.ProjectScope{ScopeType: "exclude", Value: "/static/"}); err != nil {
		t.Fatal(err)
	}
	filtered := httptest.NewRecorder()
	srv.handleHistoricalJSPush(filtered, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/js-intel/push-history?project_id=%d&run_id=%d", run.ProjectID, run.ID), nil))
	if filtered.Code != 202 {
		t.Fatal("excluded replay not queued")
	}
	if _, err := srv.flushAssetXOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reported.Load() != 1 {
		t.Fatal("excluded historical findings were replayed")
	}
	wrong := httptest.NewRecorder()
	srv.handleHistoricalJSPush(wrong, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/js-intel/push-history?project_id=%d&run_id=%d", run.ProjectID+100, run.ID), nil))
	if wrong.Code != 404 {
		t.Fatal("run from another project was accessible")
	}
}

func TestHistoricalJSReplayCheckpointResumesAcknowledgedBatches(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, _ := historicalDeliveryFixture(t)
	collector := &server{dbReady: true, cfg: &config.Config{}}
	if _, err := collector.executeJSIntelRun(context.Background(), run, prepared); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var attempts atomic.Int32
	var receivedMu sync.Mutex
	var received []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body hae.IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Assets) > 0 && attempts.Add(1) == 2 {
			cancel()
			http.Error(w, "interrupted fixture", 503)
			return
		}
		receivedMu.Lock()
		for _, a := range body.Assets {
			received = append(received, a.URL)
		}
		receivedMu.Unlock()
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(body.Assets), Total: len(body.Assets)})
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "history-fixture-token")
	platform, err := hae.NewPlatformClient(srv.ruleRuntime.engine, hae.PlatformConfig{URL: receiver.URL, Token: "history-fixture-token", Source: "ghost", HTTPTimeout: time.Second, IngestBatch: 2})
	if err != nil {
		t.Fatal(err)
	}
	srv.ruleRuntime.platform = platform
	response := httptest.NewRecorder()
	srv.handleHistoricalJSPush(response, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/js-intel/push-history?project_id=%d&run_id=%d", run.ProjectID, run.ID), nil))
	if response.Code != 202 {
		t.Fatal("replay was not queued")
	}
	items, err := core.ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(items) != 1 {
		t.Fatal(err)
	}
	if err := srv.deliverAssetXOutboxItem(ctx, items[0]); err == nil {
		t.Fatal("interruption was not observed")
	}
	db, err := sql.Open("sqlite", core.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var encoded string
	if err := db.QueryRow("SELECT payload FROM assetx_outbox WHERE id=?", items[0].ID).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	items[0].Payload = json.RawMessage(encoded)
	if err := srv.deliverAssetXOutboxItem(context.Background(), items[0]); err != nil {
		t.Fatal(err)
	}
	receivedMu.Lock()
	defer receivedMu.Unlock()
	seen := map[string]bool{}
	for _, address := range received {
		if seen[address] {
			t.Fatal("acknowledged asset batch was resent")
		}
		seen[address] = true
	}
	if len(seen) < 4 {
		t.Fatal("remaining historical batches were not delivered")
	}
}

func TestHistoricalJSReplayRestoresFailedRunCheckpointsWithoutChangingRun(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	prepared, run, hits := historicalDeliveryFixture(t)
	result := jscrawl.CrawlHistorical(context.Background(), prepared.cfg, prepared.body.HistoricalSnapshots)
	page := result.Pages[0]
	checkpoint, _ := json.Marshal(jscrawl.PageCheckpoint{Page: page, Completed: 1, Scheduled: 1})
	if err := core.SaveProjectJSPageCheckpoint(run.ProjectID, run.ID, "history-fixture", checkpoint); err != nil {
		t.Fatal(err)
	}
	run.Status = "failed"
	run.Result = ""
	run, err := core.SaveProjectJSRun(run)
	if err != nil {
		t.Fatal(err)
	}
	recovered, checksum, err := loadHistoricalSavedResult(run)
	if err != nil || !strings.HasPrefix(checksum, "checkpoints:") || len(recovered.Routes) < 1 || len(recovered.Pages) != 1 {
		t.Fatalf("checkpoint recovery failed: %v", err)
	}
	stored, err := core.GetProjectJSRun(run.ProjectID, run.ID)
	if err != nil || stored.Status != "failed" || stored.Result != "" || hits.Load() != 0 {
		t.Fatal("recovery changed run or contacted live origin")
	}
}

func TestHistoricalJSRuleReportEscapesBinaryNULForPostgres(t *testing.T) {
	page := &jscrawl.Page{URL: "https://example.test/app.js", Historical: true, ArchivedAt: "2024-01-02T00:00:00Z", HaEMatches: []hae.Match{{RuleKey: "fixture", Name: "binary", MatchedValue: "token\x00suffix"}}}
	reports := reportMatchesForPage(page, time.Now(), map[string]any{"historical": true})
	if len(reports) != 1 || reports[0].MatchedValue != `token\x00suffix` || strings.ContainsRune(reports[0].MatchedValue, 0) {
		t.Fatal("binary report remained incompatible with PostgreSQL")
	}
}
