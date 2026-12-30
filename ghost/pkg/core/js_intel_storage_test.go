package core

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func createJSStorageProject(t *testing.T) Project {
	t.Helper()
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	project, err := CreateProject("JS storage", "src", "", "active")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	return project
}

func createJSRun(t *testing.T, projectID int, name, status string) ProjectJSRun {
	t.Helper()
	run, err := SaveProjectJSRun(ProjectJSRun{
		ProjectID: projectID,
		Name:      name,
		Seeds:     `["https://example.test"]`,
		Config:    `{}`,
		Status:    status,
	})
	if err != nil {
		t.Fatalf("SaveProjectJSRun(%s): %v", name, err)
	}
	return run
}

func TestProjectJSStorageMigratesLegacyRunColumns(t *testing.T) {
	useTemporaryStorage(t)
	if err := os.MkdirAll(filepath.Dir(DBPath), 0700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	db, err := sql.Open("sqlite", DBPath)
	if err != nil {
		t.Fatalf("open legacy database: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.Exec(`
		CREATE TABLE projects (
			id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, type TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);
		CREATE TABLE project_js_runs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
			name TEXT NOT NULL, seeds TEXT NOT NULL DEFAULT '', config TEXT NOT NULL DEFAULT '',
			result TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'queued', error TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL
		);
		INSERT INTO projects(id,name,type,description,status,created_at,updated_at)
			VALUES(1,'legacy','src','','active',?,?);
		INSERT INTO project_js_runs(id,project_id,name,seeds,config,result,status,error,created_at,updated_at)
			VALUES(1,1,'legacy run','[]','{}','','queued','',?,?);
	`, now, now, now, now)
	if err != nil {
		db.Close()
		t.Fatalf("create legacy schema: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close legacy database: %v", err)
	}

	if err := InitDB(); err != nil {
		t.Fatalf("migrate legacy database: %v", err)
	}
	if err := InitDB(); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	run, err := GetProjectJSRun(1, 1)
	if err != nil {
		t.Fatalf("GetProjectJSRun: %v", err)
	}
	if run.Attempt != 1 || run.ProgressCompleted != 0 || run.ProgressTotal != 0 || run.RetryOf != nil {
		t.Fatalf("unexpected migrated run: %+v", run)
	}

	db, err = openDB()
	if err != nil {
		t.Fatalf("open migrated database: %v", err)
	}
	defer db.Close()
	columns, err := tableColumns(db, "project_js_runs")
	if err != nil {
		t.Fatalf("inspect project_js_runs: %v", err)
	}
	for _, column := range []string{"progress_completed", "progress_total", "current_url", "started_at", "finished_at", "retry_of", "attempt", "trigger_type", "source_run_id", "batch_index"} {
		if _, ok := columns[column]; !ok {
			t.Errorf("migration did not add %s", column)
		}
	}
	for _, table := range []string{"users", "project_js_run_payloads", "project_js_pages", "project_js_page_checkpoints",
		"project_js_files", "project_js_inline_scripts", "project_js_routes", "project_js_source_maps", "project_js_parameters",
		"project_js_findings", "assetx_outbox_state", "assetx_outbox_content"} {
		var found string
		if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&found); err != nil {
			t.Errorf("missing table %s: %v", table, err)
		}
	}
}

func TestProjectJSRunLargePayloadAndProgress(t *testing.T) {
	project := createJSStorageProject(t)
	largeResult := `{"blob":"` + strings.Repeat("a", maxInlineProjectJSRunResult+1024) + `"}`
	run, err := SaveProjectJSRun(ProjectJSRun{
		ProjectID: project.ID, Name: "large", Seeds: `[]`, Config: `{}`,
		Result: largeResult, Status: "running", ProgressTotal: 10,
	})
	if err != nil {
		t.Fatalf("SaveProjectJSRun large result: %v", err)
	}
	if run.Result != largeResult || run.StartedAt == nil || run.Attempt != 1 {
		t.Fatalf("large run did not round trip: len=%d started=%v attempt=%d", len(run.Result), run.StartedAt, run.Attempt)
	}
	updated, err := UpdateProjectJSRunProgress(project.ID, run.ID, 4, 10, "https://example.test/app.js")
	if err != nil {
		t.Fatalf("UpdateProjectJSRunProgress: %v", err)
	}
	if updated.ProgressCompleted != 4 || updated.ProgressTotal != 10 || updated.CurrentURL == "" || updated.Result != largeResult {
		t.Fatalf("unexpected updated progress: %+v len(result)=%d", updated, len(updated.Result))
	}
	if _, err := UpdateProjectJSRunProgress(project.ID, run.ID, 11, 10, ""); err == nil {
		t.Fatal("invalid progress was accepted")
	}
	payload, err := LoadProjectJSRunPayload(project.ID, run.ID)
	if err != nil || string(payload) != largeResult {
		t.Fatalf("LoadProjectJSRunPayload: err=%v len=%d", err, len(payload))
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	var inlineLength, originalSize int
	var codec string
	if err := db.QueryRow(`SELECT length(result) FROM project_js_runs WHERE id=?`, run.ID).Scan(&inlineLength); err != nil {
		t.Fatalf("read inline result: %v", err)
	}
	if err := db.QueryRow(`SELECT codec,original_size FROM project_js_run_payloads WHERE run_id=?`, run.ID).Scan(&codec, &originalSize); err != nil {
		t.Fatalf("read compressed payload: %v", err)
	}
	if inlineLength != 0 || codec != "gzip-json" || originalSize != len(largeResult) {
		t.Fatalf("unexpected payload storage: inline=%d codec=%s size=%d", inlineLength, codec, originalSize)
	}

	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte(`{}`))
	_ = writer.Close()
	if _, err := decodeProjectJSPayload("gzip-json", compressed.Bytes(), 3, ""); err == nil {
		t.Fatal("incorrect advertised payload length was accepted")
	}
}

func TestProjectJSUnlimitedPayloadAndCheckpointStorage(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "unlimited storage", "running")
	payload := json.RawMessage(`{"blob":"` + strings.Repeat("r", 64<<20+1) + `"}`)
	checkpoint := json.RawMessage(`{"evidence":"` + strings.Repeat("c", 16<<20+1) + `"}`)
	if err := SaveProjectJSPageCheckpoint(project.ID, run.ID, "https://example.test/large.js", checkpoint); err != nil {
		t.Fatalf("checkpoint larger than former 16MB ceiling: %v", err)
	}
	stored, err := LoadProjectJSPageCheckpoint(project.ID, run.ID, "https://example.test/large.js")
	if err != nil || !bytes.Equal(stored.Checkpoint, checkpoint) {
		t.Fatalf("large checkpoint did not round trip: %v", err)
	}
	if _, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", payload, ProjectJSStructuredResult{}); err != nil {
		t.Fatalf("result larger than former 64MB ceiling: %v", err)
	}
	decoded, err := LoadProjectJSRunPayload(project.ID, run.ID)
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatalf("large result did not round trip: %v", err)
	}
	compressed, digest, err := compressProjectJSPayload(json.RawMessage(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{-1, 1, 999} {
		if _, err := decodeProjectJSPayload("gzip-json", compressed, size, digest); err == nil {
			t.Fatalf("corrupt length %d accepted", size)
		}
	}
	if _, err := decodeProjectJSPayload("gzip-json", compressed, len(`{"ok":true}`), strings.Repeat("0", 64)); err == nil {
		t.Fatal("corrupt checksum accepted")
	}
}

func TestProjectJSRunMetaDoesNotLoadPayload(t *testing.T) {
	project := createJSStorageProject(t)
	largeResult := `{"blob":"` + strings.Repeat("m", maxInlineProjectJSRunResult+1024) + `"}`
	run, err := SaveProjectJSRun(ProjectJSRun{
		ProjectID: project.ID, Name: "meta", Seeds: `[]`, Config: `{}`,
		Result: largeResult, Status: "done",
	})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := GetProjectJSRunMeta(project.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Status != "done" || meta.Result != "" {
		t.Fatalf("metadata unexpectedly loaded payload: status=%s result-bytes=%d", meta.Status, len(meta.Result))
	}
	detail, err := GetProjectJSRun(project.ID, run.ID)
	if err != nil || len(detail.Result) != len(largeResult) {
		t.Fatalf("detail did not load payload: err=%v bytes=%d", err, len(detail.Result))
	}
}

func TestProjectJSAutoRunIsIdempotentByParentRun(t *testing.T) {
	project := createJSStorageProject(t)
	input := ProjectJSRun{
		ProjectID: project.ID, Name: "automatic", Seeds: `["https://example.test/"]`,
		Config: `{}`, Status: "queued", Trigger: "auto_httpx", SourceRunID: "parent-run-1", BatchIndex: 0,
	}
	first, created, err := SaveProjectJSAutoRun(input)
	if err != nil || !created || first.ID < 1 {
		t.Fatalf("first automatic run: run=%+v created=%v err=%v", first, created, err)
	}
	second, created, err := SaveProjectJSAutoRun(input)
	if err != nil || created || second.ID != first.ID {
		t.Fatalf("idempotent automatic run: first=%d second=%+v created=%v err=%v", first.ID, second, created, err)
	}
	if second.Trigger != "auto_httpx" || second.SourceRunID != "parent-run-1" || second.BatchIndex != 0 {
		t.Fatalf("automatic provenance did not round trip: %+v", second)
	}
}

func projectJSResultFixture(version int) ProjectJSStructuredResult {
	if version == 1 {
		return ProjectJSStructuredResult{
			Pages: []ProjectJSPage{{URL: "https://example.test/app.js", Source: "js", HTTPStatus: 200, BodyLength: 100, BodySHA256: "old"}},
			Files: []ProjectJSFile{
				{URL: "https://example.test/app.js", Source: "js", HTTPStatus: 200, BodyLength: 100, BodySHA256: "old", KeyScore: 10, Reasons: []string{"references"}},
				{URL: "https://example.test/removed.js", Source: "js", HTTPStatus: 200, BodySHA256: "removed"},
			},
			InlineScripts: []ProjectJSInlineScript{{PageURL: "https://example.test/", ScriptIndex: 0, Type: "classic", BodyLength: 20, BodySHA256: "inline-old", EndpointCount: 1, KeyScore: 10, Reasons: []string{"builtin_endpoints"}}},
			Routes: []ProjectJSRoute{
				{Value: "/api/users", Kind: "api", Methods: []string{"GET"}, Sources: []string{"https://example.test/app.js"}, Rules: []string{"fetch"}, Parameters: []string{"id"}},
				{Value: "/api/removed", Kind: "api", Methods: []string{"GET"}},
			},
			SourceMaps: []ProjectJSSourceMap{{URL: "https://example.test/app.js.map", Version: 3, File: "app.js", Sources: []string{"src/a.js"}, HasContent: true, BytesRecovered: 100}},
			Parameters: []ProjectJSParameter{{Name: "id", Scope: "route", Owner: "/api/users"}},
			Findings:   []ProjectJSFinding{{SourceURL: "https://example.test/app.js", Engine: "builtin", Type: "secret", Rule: "api_key", DisplayValue: "abc...xyz", Severity: "high"}},
		}
	}
	return ProjectJSStructuredResult{
		Pages: []ProjectJSPage{{URL: "https://example.test/app.js", Source: "js", HTTPStatus: 200, BodyLength: 120, BodySHA256: "new"}},
		Files: []ProjectJSFile{
			{URL: "https://example.test/app.js", Source: "js", HTTPStatus: 200, BodyLength: 120, BodySHA256: "new", IsKey: true, KeyScore: 50, EndpointCount: 2, Reasons: []string{"builtin_endpoints", "references"}},
			{URL: "https://example.test/new.js", Source: "js", HTTPStatus: 200, BodySHA256: "added", KeyScore: 30, IsKey: true},
		},
		InlineScripts: []ProjectJSInlineScript{{PageURL: "https://example.test/", ScriptIndex: 0, Type: "module", BodyLength: 30, BodySHA256: "inline-new", EndpointCount: 2, IsKey: true, KeyScore: 45, Reasons: []string{"builtin_endpoints", "module_script"}}, {PageURL: "https://example.test/", ScriptIndex: 1, Type: "classic", BodyLength: 5, BodySHA256: "inline-added", KeyScore: 0}},
		Routes: []ProjectJSRoute{
			{Value: "/api/users", Kind: "api", Methods: []string{"POST", "GET"}, Sources: []string{"https://example.test/app.js"}, Rules: []string{"fetch"}, Parameters: []string{"name", "id"}},
			{Value: "/api/new", Kind: "api", Methods: []string{"POST"}},
		},
		SourceMaps: []ProjectJSSourceMap{
			{URL: "https://example.test/app.js.map", Version: 3, File: "app.js", Sources: []string{"src/b.js"}, HasContent: true, BytesRecovered: 120},
			{URL: "https://example.test/new.js.map", Version: 3, File: "new.js", Sources: []string{"src/new.js"}},
		},
		Parameters: []ProjectJSParameter{{Name: "name", Scope: "route", Owner: "/api/users"}},
		Findings:   []ProjectJSFinding{{SourceURL: "https://example.test/app.js", Engine: "hae", RuleKey: "sensitive/token", Rule: "token", DisplayValue: "raw-must-not-persist", Severity: "high", Protected: true}},
	}
}

func TestProjectJSStructuredResultDiffPaginationAndCompletion(t *testing.T) {
	project := createJSStorageProject(t)
	base := createJSRun(t, project.ID, "base", "running")
	target := createJSRun(t, project.ID, "target", "running")
	if err := ReplaceProjectJSStructuredResult(project.ID, base.ID, projectJSResultFixture(1)); err != nil {
		t.Fatalf("replace base result: %v", err)
	}
	if err := ReplaceProjectJSStructuredResult(project.ID, target.ID, projectJSResultFixture(2)); err != nil {
		t.Fatalf("replace target result: %v", err)
	}
	files, err := ListProjectJSFiles(project.ID, target.ID, 1, 1)
	if err != nil || files.Total != 2 || files.TotalPages != 2 || len(files.Items) != 1 {
		t.Fatalf("file pagination: err=%v page=%+v", err, files)
	}
	routes, err := ListProjectJSRoutes(project.ID, target.ID, 1, 1)
	if err != nil || routes.Total != 2 || routes.TotalPages != 2 || len(routes.Items) != 1 {
		t.Fatalf("route pagination: err=%v page=%+v", err, routes)
	}
	inline, err := ListProjectJSInlineScripts(project.ID, target.ID, 1, 20)
	if err != nil || inline.Total != 2 || len(inline.Items) != 2 || !inline.Items[0].IsKey {
		t.Fatalf("inline pagination: err=%v page=%+v", err, inline)
	}
	diff, err := DiffProjectJSRuns(project.ID, base.ID, target.ID)
	if err != nil {
		t.Fatalf("DiffProjectJSRuns: %v", err)
	}
	if len(diff.Files.Added) != 1 || diff.Files.Added[0].URL != "https://example.test/new.js" ||
		len(diff.Files.Removed) != 1 || len(diff.Files.Changed) != 1 {
		t.Fatalf("unexpected file diff: %+v", diff.Files)
	}
	if strings.Join(diff.Files.Changed[0].ChangedFields, ",") != "body_sha256,key_score,is_key,endpoint_count,reasons" {
		t.Fatalf("unstable file changed fields: %v", diff.Files.Changed[0].ChangedFields)
	}
	if len(diff.Routes.Added) != 1 || len(diff.Routes.Removed) != 1 || len(diff.Routes.Changed) != 1 ||
		strings.Join(diff.Routes.Changed[0].After.Methods, ",") != "GET,POST" ||
		strings.Join(diff.Routes.Changed[0].After.Parameters, ",") != "id,name" {
		t.Fatalf("unexpected route diff: %+v", diff.Routes)
	}
	if len(diff.InlineScripts.Added) != 1 || len(diff.InlineScripts.Changed) != 1 ||
		len(diff.Parameters.Added) != 1 || len(diff.Parameters.Removed) != 1 ||
		len(diff.SourceMaps.Added) != 1 || len(diff.SourceMaps.Changed) != 1 ||
		len(diff.Findings.Added) != 1 || len(diff.Findings.Removed) != 1 {
		t.Fatalf("unexpected secondary diff: params=%+v maps=%+v findings=%+v", diff.Parameters, diff.SourceMaps, diff.Findings)
	}
	if diff.Findings.Added[0].DisplayValue != "[受保护的匹配值]" || strings.Contains(diff.Findings.Added[0].DisplayValue, "raw-must") {
		t.Fatalf("protected value persisted: %+v", diff.Findings.Added[0])
	}

	checkpoint := json.RawMessage(`{"queue":["https://example.test/chunk.js"]}`)
	if err := SaveProjectJSPageCheckpoint(project.ID, target.ID, "https://example.test/app.js", checkpoint); err != nil {
		t.Fatalf("SaveProjectJSPageCheckpoint: %v", err)
	}
	loadedCheckpoint, err := LoadProjectJSPageCheckpoint(project.ID, target.ID, "https://example.test/app.js")
	if err != nil || string(loadedCheckpoint.Checkpoint) != string(checkpoint) {
		t.Fatalf("LoadProjectJSPageCheckpoint: err=%v checkpoint=%+v", err, loadedCheckpoint)
	}
	completePayload := json.RawMessage(`{"stats":{"js_files":2}}`)
	completed, err := CompleteProjectJSRun(project.ID, target.ID, "done", "", completePayload, projectJSResultFixture(2))
	if err != nil {
		t.Fatalf("CompleteProjectJSRun: %v", err)
	}
	if completed.Status != "done" || completed.FinishedAt == nil || completed.Result != string(completePayload) {
		t.Fatalf("unexpected completed run: %+v", completed)
	}
	checkpoints, err := ListProjectJSPageCheckpoints(project.ID, target.ID)
	if err != nil || len(checkpoints) != 0 {
		t.Fatalf("completed checkpoints were retained: err=%v checkpoints=%+v", err, checkpoints)
	}

	queued := createJSRun(t, project.ID, "queued", "queued")
	running := createJSRun(t, project.ID, "running", "running")
	recoverable, err := ListRecoverableProjectJSRuns()
	if err != nil {
		t.Fatalf("ListRecoverableProjectJSRuns: %v", err)
	}
	ids := make([]int, 0, len(recoverable))
	for _, item := range recoverable {
		ids = append(ids, item.ID)
	}
	if !containsInt(ids, queued.ID) || !containsInt(ids, running.ID) || containsInt(ids, target.ID) {
		t.Fatalf("unexpected recoverable runs: %v", ids)
	}
}

func containsInt(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestProjectJSCompleteIsAtomicAndCascades(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "atomic", "running")
	original := projectJSResultFixture(1)
	if err := ReplaceProjectJSStructuredResult(project.ID, run.ID, original); err != nil {
		t.Fatalf("replace original result: %v", err)
	}
	invalid := projectJSResultFixture(2)
	invalid.Files[0].URL = ""
	if _, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", json.RawMessage(`{"new":true}`), invalid); err == nil {
		t.Fatal("invalid structured result completed")
	}
	stored, err := GetProjectJSRun(project.ID, run.ID)
	if err != nil || stored.Status != "running" || stored.Result != "" {
		t.Fatalf("failed completion mutated run: err=%v run=%+v", err, stored)
	}
	files, err := ListProjectJSFiles(project.ID, run.ID, 1, 20)
	if err != nil || files.Total != 2 || files.Items[0].URL != "https://example.test/app.js" {
		t.Fatalf("failed completion replaced structured rows: err=%v files=%+v", err, files)
	}
	if err := DeleteProject(project.ID); err != nil {
		t.Fatalf("DeleteProject: %v", err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	for _, table := range []string{"project_js_runs", "project_js_run_payloads", "project_js_pages", "project_js_files", "project_js_inline_scripts",
		"project_js_routes", "project_js_source_maps", "project_js_parameters", "project_js_findings"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil || count != 0 {
			t.Errorf("cascade %s: count=%d err=%v", table, count, err)
		}
	}
}

func TestProjectJSCompletePersistsBinaryMatchDisplay(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "binary match", "running")
	result := projectJSResultFixture(1)
	result.Findings[0].DisplayValue = "before\x00after"
	result.Findings = append(result.Findings, ProjectJSFinding{
		SourceURL: "https://example.test/app.js", Engine: "hae", Rule: "protected",
		DisplayValue: strings.Repeat("private\x00", 3000), Protected: true,
	})
	payload := json.RawMessage(`{"match":"before\u0000after"}`)
	completed, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", payload, result)
	if err != nil || completed.Status != "done" {
		t.Fatalf("binary match aborted completion: %+v %v", completed, err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var display string
	if err := db.QueryRow("SELECT display_value FROM project_js_findings WHERE run_id=? AND engine='builtin'", run.ID).Scan(&display); err != nil {
		t.Fatal(err)
	}
	if display != `before\u0000after` {
		t.Fatalf("binary separator not preserved visibly: %q", display)
	}
	if err := db.QueryRow("SELECT display_value FROM project_js_findings WHERE run_id=? AND engine='hae'", run.ID).Scan(&display); err != nil {
		t.Fatal(err)
	}
	if display != "[受保护的匹配值]" {
		t.Fatalf("protected value persisted: %q", display)
	}
	stored, err := GetProjectJSRun(project.ID, run.ID)
	if err != nil || stored.Result != string(payload) {
		t.Fatalf("original JSON payload changed: %v", err)
	}
}

func TestAssetXOutboxLifecycleAndStableDedup(t *testing.T) {
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	first, err := EnqueueAssetXOutbox("ingest", json.RawMessage(`{"b":2,"a":1}`), "")
	if err != nil {
		t.Fatalf("enqueue first: %v", err)
	}
	duplicate, err := EnqueueAssetXOutbox("ingest", json.RawMessage(`{ "a": 1, "b": 2 }`), "")
	if err != nil || duplicate.ID != first.ID {
		t.Fatalf("stable dedup failed: err=%v first=%d duplicate=%d", err, first.ID, duplicate.ID)
	}
	if string(first.Payload) != `{"a":1,"b":2}` {
		t.Fatalf("payload was not canonicalized: %s", first.Payload)
	}
	if _, err := EnqueueAssetXOutbox("unknown", json.RawMessage(`{}`), ""); err == nil {
		t.Fatal("invalid outbox kind was accepted")
	}

	claimed, err := ClaimDueAssetXOutbox(10, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].ID != first.ID || claimed[0].Attempts != 1 {
		t.Fatalf("claim first: err=%v items=%+v", err, claimed)
	}
	if err := MarkAssetXOutboxFailed(first.ID, "temporary network failure", time.Hour); err != nil {
		t.Fatalf("MarkAssetXOutboxFailed: %v", err)
	}
	stats, err := GetAssetXOutboxStats()
	if err != nil || stats.Failed != 1 || stats.Due != 0 {
		t.Fatalf("failed stats: err=%v stats=%+v", err, stats)
	}
	if err := RetryAssetXOutbox(first.ID); err != nil {
		t.Fatalf("RetryAssetXOutbox: %v", err)
	}
	claimed, err = ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
		t.Fatalf("claim retried: err=%v items=%+v", err, claimed)
	}
	if err := MarkAssetXOutboxDead(first.ID, "cannot decrypt payload"); err != nil {
		t.Fatalf("MarkAssetXOutboxDead: %v", err)
	}
	stats, err = GetAssetXOutboxStats()
	if err != nil || stats.Dead != 1 {
		t.Fatalf("dead stats: err=%v stats=%+v", err, stats)
	}
	if retried, err := RetryAllAssetXOutbox(); err != nil || retried != 1 {
		t.Fatalf("RetryAllAssetXOutbox: count=%d err=%v", retried, err)
	}
	claimed, err = ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim after retry all: err=%v items=%+v", err, claimed)
	}
	if err := MarkAssetXOutboxDelivered(first.ID); err != nil {
		t.Fatalf("MarkAssetXOutboxDelivered: %v", err)
	}
	page, err := ListAssetXOutbox("delivered", 1, 20)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || len(page.Items[0].Payload) != 0 {
		t.Fatalf("ListAssetXOutbox: err=%v page=%+v", err, page)
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	old := sortableDBTime(time.Now().Add(-48 * time.Hour))
	if _, err := db.Exec(`UPDATE assetx_outbox SET delivered_at=? WHERE id=?`, old, first.ID); err != nil {
		db.Close()
		t.Fatalf("age delivered item: %v", err)
	}
	db.Close()
	if pruned, err := PruneAssetXOutbox(time.Now().Add(-24 * time.Hour)); err != nil || pruned != 1 {
		t.Fatalf("PruneAssetXOutbox: count=%d err=%v", pruned, err)
	}
}

func TestAssetXOutboxConcurrentClaimAndExpiredLease(t *testing.T) {
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	const total = 40
	for index := 0; index < total; index++ {
		payload := json.RawMessage(fmt.Sprintf(`{"index":%d}`, index))
		if _, err := EnqueueAssetXOutbox("rule_matches", payload, ""); err != nil {
			t.Fatalf("enqueue %d: %v", index, err)
		}
	}
	var wg sync.WaitGroup
	claimedIDs := make(chan int64, total)
	errorsFound := make(chan error, 8)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				items, err := ClaimDueAssetXOutbox(3, time.Minute)
				if err != nil {
					errorsFound <- err
					return
				}
				if len(items) == 0 {
					return
				}
				for _, item := range items {
					claimedIDs <- item.ID
				}
			}
		}()
	}
	wg.Wait()
	close(claimedIDs)
	close(errorsFound)
	for err := range errorsFound {
		t.Errorf("concurrent claim: %v", err)
	}
	seen := make(map[int64]int, total)
	for id := range claimedIDs {
		seen[id]++
	}
	if len(seen) != total {
		t.Fatalf("claimed %d unique items, want %d", len(seen), total)
	}
	duplicates := make([]int64, 0)
	for id, count := range seen {
		if count != 1 {
			duplicates = append(duplicates, id)
		}
	}
	if len(duplicates) != 0 {
		sort.Slice(duplicates, func(i, j int) bool { return duplicates[i] < duplicates[j] })
		t.Fatalf("items claimed more than once: %v", duplicates)
	}

	var staleID int64
	for id := range seen {
		staleID = id
		break
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if _, err := db.Exec(`UPDATE assetx_outbox SET lease_until=? WHERE id=?`, sortableDBTime(time.Now().Add(-time.Minute)), staleID); err != nil {
		db.Close()
		t.Fatalf("expire lease: %v", err)
	}
	db.Close()
	reclaimed, err := ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].ID != staleID || reclaimed[0].Attempts != 2 {
		t.Fatalf("reclaim expired lease: err=%v items=%+v stale=%d", err, reclaimed, staleID)
	}
}
