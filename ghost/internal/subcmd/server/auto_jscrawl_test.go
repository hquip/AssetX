package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func autoJSTestAsset(rawURL, sourceHost string, status int, contentType string, bodyLength int64, candidate bool) *models.Asset {
	result := &httpx.Result{
		URL: rawURL, FinalURL: rawURL, Host: sourceHost, Status: status,
		ContentType: contentType, ContentLength: bodyLength, Alive: status > 0,
		JSCandidate: candidate,
	}
	return result.ToAsset()
}

func TestProjectAutoJSSeedsUseCandidateMatrixAndScope(t *testing.T) {
	policy := projectAutoJSPolicy{
		roots:    []string{"example.test"},
		excludes: []string{"blocked.example.test", "/logout"},
	}
	assets := []*models.Asset{
		autoJSTestAsset("https://app.example.test/?token=secret", "app.example.test", 200, "text/html", 100, true),
		autoJSTestAsset("https://app.example.test/", "app.example.test", 200, "text/html", 100, true),
		autoJSTestAsset("https://auth.example.test/login", "auth.example.test", 401, "text/html", 80, true),
		autoJSTestAsset("https://deny.example.test/", "deny.example.test", 403, "text/html", 80, true),
		autoJSTestAsset("https://spa.example.test/missing", "spa.example.test", 404, "text/html", 80, true),
		autoJSTestAsset("https://rate.example.test/app.js", "rate.example.test", 429, "application/javascript", 80, true),
		autoJSTestAsset("https://error.example.test/", "error.example.test", 500, "text/html", 80, true),
		autoJSTestAsset("https://app.example.test/empty", "app.example.test", 204, "text/html", 0, false),
		autoJSTestAsset("https://app.example.test/cache", "app.example.test", 304, "text/html", 0, false),
		autoJSTestAsset("https://api.example.test/status", "api.example.test", 502, "application/json", 40, false),
		autoJSTestAsset("https://blocked.example.test/", "blocked.example.test", 200, "text/html", 80, true),
		autoJSTestAsset("https://app.example.test/logout", "app.example.test", 200, "text/html", 80, true),
		// A project host redirected to an unrelated identity provider is alive,
		// but must not become an automatic crawl seed.
		autoJSTestAsset("https://login.other.test/", "app.example.test", 200, "text/html", 80, true),
	}
	want := []string{
		"https://app.example.test/", "https://auth.example.test/login", "https://deny.example.test/",
		"https://error.example.test/", "https://rate.example.test/app.js", "https://spa.example.test/missing",
	}
	if got := projectAutoJSSeedsFromAssets(assets, policy, 500); !reflect.DeepEqual(got, want) {
		t.Fatalf("automatic JS seeds=%v want=%v", got, want)
	}
}

func historicalTestAsset(logicalURL, category, digest string, score int) *models.Asset {
	asset := models.NewAsset().WithURL(logicalURL).WithSource("wayback").WithTags("historical", "high-value")
	asset.PopulateURLIdentity()
	asset.Raw = map[string]string{
		"historical_canonical_url": logicalURL,
		"historical_category":      category,
		"historical_score":         fmt.Sprintf("%d", score),
		"snapshot_raw_url":         "https://web.archive.org/web/20240102112233id_/" + logicalURL,
		"timestamp":                "20240102112233",
		"archived_at":              "2024-01-02T11:22:33Z",
		"mimetype":                 "application/javascript",
		"statuscode":               "200",
		"digest":                   digest,
	}
	return asset
}

func TestProjectHistoricalSnapshotsKeepOnlyFetchableHighValueRecords(t *testing.T) {
	policy := projectAutoJSPolicy{roots: []string{"example.test"}, excludes: []string{"blocked.example.test"}}
	duplicate := historicalTestAsset("https://app.example.test/static/main.js?cache=2", "javascript", "digest-js", 88)
	duplicate.Raw["historical_canonical_url"] = "https://app.example.test/static/main.js"
	assets := []*models.Asset{
		historicalTestAsset("https://app.example.test/static/main.js", "javascript", "digest-js", 90),
		duplicate,
		historicalTestAsset("https://app.example.test/static/other.js", "javascript", "digest-js", 89),
		historicalTestAsset("https://app.example.test/static/main.js", "javascript", "digest-js-v2", 87),
		historicalTestAsset("https://app.example.test/static/main.js.map", "source_map", "digest-map", 96),
		historicalTestAsset("https://app.example.test/_next/build-manifest.json", "manifest", "digest-manifest", 92),
		historicalTestAsset("https://api.example.test/v1/users", "api", "digest-api", 80),
		historicalTestAsset("https://blocked.example.test/app.js", "javascript", "digest-blocked", 90),
		historicalTestAsset("https://outside.test/app.js", "javascript", "digest-outside", 90),
	}
	got := projectHistoricalSnapshotsFromAssets(assets, policy, 100)
	if len(got) != 5 {
		t.Fatalf("historical snapshots=%+v", got)
	}
	if got[0].Category != "source_map" || got[1].Category != "manifest" ||
		got[2].Category != "javascript" || got[3].Category != "javascript" || got[4].Category != "javascript" {
		t.Fatalf("historical priority order=%+v", got)
	}
	for _, snapshot := range got {
		if !strings.Contains(snapshot.SnapshotURL, "id_/") || strings.Contains(snapshot.URL, "outside.test") {
			t.Fatalf("invalid historical snapshot=%+v", snapshot)
		}
	}
}

func TestHistoricalJSRunUsesLogicalURLs(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	project, err := core.CreateProject("Historical JS", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch("/api/historical", {method:"POST"})`)
	}))
	defer archive.Close()
	logical := "https://app.example.test/static/old.js"
	body := jsIntelRunRequest{
		ProjectID: project.ID, Name: "Historical", Async: true,
		jscrawlReq: jscrawlReq{
			Seeds: []string{logical}, MaxPages: 1, MaxDepth: 1, Concurrency: 1,
			TimeoutSec: 2, HardTimeoutSec: 5, SameHostOnly: true,
			HistoricalSnapshots: []jscrawl.HistoricalSnapshot{{
				URL: logical, SnapshotURL: archive.URL, MIMEType: "application/javascript",
				StatusCode: 200, Digest: "old-digest", ArchivedAt: "2024-01-02T11:22:33Z",
			}},
		},
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		t.Fatal(err)
	}
	run, _, err := core.SaveProjectJSTriggeredRun(core.ProjectJSRun{
		ProjectID: project.ID, Name: prepared.name, Seeds: prepared.seedsJSON, Config: prepared.storedConfig,
		Status: "queued", Trigger: autoHistoricalJSTrigger, SourceRunID: "parent-history", BatchIndex: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5), jsJobs: map[string]*jsIntelJob{}}
	server.startJSIntelJob(run, prepared)
	completed := waitJSIntelRun(t, project.ID, run.ID, "done")
	var result jscrawl.Result
	if err := json.Unmarshal([]byte(completed.Result), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Pages) != 1 || result.Pages[0].URL != logical || !result.Pages[0].Historical || result.Pages[0].SnapshotURL != archive.URL {
		t.Fatalf("historical result provenance=%+v", result.Pages)
	}
	if len(result.Routes) != 1 || result.Routes[0].Value != "/api/historical" {
		t.Fatalf("historical routes=%+v", result.Routes)
	}
}

func TestParentRunCreatesAndCompletesHistoricalJSChild(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	project, err := core.CreateProject("Historical Parent", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "example.test"}); err != nil {
		t.Fatal(err)
	}

	archiveRequests := make(chan string, 4)
	archiveProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case archiveRequests <- r.URL.String():
		default:
		}
		if r.URL.Hostname() != "web.archive.org" || !strings.Contains(r.URL.Path, "id_/https://app.example.test/static/old.js") {
			http.Error(w, "unexpected archive URL", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const routes=[{path:"/admin/:id"}]; fetch("/api/from-archive", {method:"POST"})`)
	}))
	defer archiveProxy.Close()

	const parentID = "parent-history-e2e"
	logical := "https://app.example.test/static/old.js"
	asset := historicalTestAsset(logical, "javascript", "digest-history", 94)
	asset.Raw["snapshot_raw_url"] = "http://web.archive.org/web/20240102112233id_/" + logical
	savedRequest := searchReq{
		ProjectID: project.ID, Target: "example.test", Sources: []string{"wayback"},
		Timeout: 5, Concurrency: 1, Proxy: archiveProxy.URL, AutoHistory: true,
	}
	if err := core.SaveTaskCheckpoint(parentID, savedRequest); err != nil {
		t.Fatal(err)
	}
	if err := core.UpdateTaskCheckpointSource(parentID, "wayback", core.CheckpointSourceState{
		Status: "success", Count: 1, UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, []*models.Asset{asset}); err != nil {
		t.Fatal(err)
	}

	srv := &server{
		dbReady: true, cfg: &config.Config{}, store: newRunStore(5),
		jsJobs: map[string]*jsIntelJob{},
	}
	requestBody, _ := json.Marshal(savedRequest)
	request := httptest.NewRequest(http.MethodPost, "/api/run?resume="+parentID, strings.NewReader(string(requestBody)))
	response := httptest.NewRecorder()
	srv.handleRun(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("parent submit status=%d body=%s", response.Code, response.Body.String())
	}

	deadline := time.Now().Add(8 * time.Second)
	var parent runEntry
	for time.Now().Before(deadline) {
		entry, ok := srv.store.get(parentID)
		if ok {
			parent = entry.snapshotJSON()
			if parent.Status != "running" {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if parent.Status != "done" || parent.HistoricalJSRunID < 1 || parent.HistoricalJSSeeds != 1 || parent.HistoricalJSError != "" {
		t.Fatalf("parent historical metadata status=%q run_id=%d seeds=%d error=%q",
			parent.Status, parent.HistoricalJSRunID, parent.HistoricalJSSeeds, parent.HistoricalJSError)
	}

	resultResponse := httptest.NewRecorder()
	srv.handleResult(resultResponse, httptest.NewRequest(http.MethodGet, "/api/result?id="+parentID, nil))
	if resultResponse.Code != http.StatusOK {
		t.Fatalf("parent result status=%d body=%s", resultResponse.Code, resultResponse.Body.String())
	}
	var parentPayload struct {
		HistoricalRunID int    `json:"historical_js_run_id"`
		HistoricalSeeds int    `json:"historical_js_seeds"`
		HistoricalError string `json:"historical_js_error"`
	}
	if err := json.Unmarshal(resultResponse.Body.Bytes(), &parentPayload); err != nil {
		t.Fatal(err)
	}
	if parentPayload.HistoricalRunID != parent.HistoricalJSRunID || parentPayload.HistoricalSeeds != 1 || parentPayload.HistoricalError != "" {
		t.Fatalf("parent result historical fields=%+v", parentPayload)
	}

	completed := waitJSIntelRun(t, project.ID, parent.HistoricalJSRunID, "done")
	if completed.Trigger != autoHistoricalJSTrigger || completed.SourceRunID != parentID {
		t.Fatalf("historical child lineage=%+v", completed)
	}
	var result jscrawl.Result
	if err := json.Unmarshal([]byte(completed.Result), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Pages) != 1 || result.Pages[0].URL != logical || !result.Pages[0].Historical ||
		result.Pages[0].SnapshotURL != asset.Raw["snapshot_raw_url"] || result.Pages[0].ArchiveDigest != "digest-history" {
		t.Fatalf("historical child provenance=%+v", result.Pages)
	}
	foundRoute := false
	for _, route := range result.Routes {
		if route.Value == "/api/from-archive" {
			foundRoute = true
		}
	}
	if !foundRoute {
		t.Fatalf("historical child routes=%+v", result.Routes)
	}
	select {
	case requested := <-archiveRequests:
		if !strings.HasPrefix(requested, "http://web.archive.org/web/") || strings.Contains(requested, "app.example.test/static/old.js?") {
			t.Fatalf("unexpected historical network request=%q", requested)
		}
	case <-time.After(time.Second):
		t.Fatal("historical child did not request the archive proxy")
	}
}

func TestEnqueueProjectAutoJSIntelIsPersistentAndIdempotent(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	project, err := core.CreateProject("Auto JS", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<script src="/app.js"></script>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/automatic")`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	probe := httpx.New(httpx.Config{Concurrency: 1, Timeout: 2 * time.Second, FollowRedirects: true})
	results := probe.Run(context.Background(), []string{target.URL + "/?token=do-not-persist"}, nil)
	if len(results) != 1 || !results[0].JSCandidate {
		t.Fatalf("probe result=%+v", results)
	}
	server := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5), jsJobs: map[string]*jsIntelJob{}}
	entry := &runEntry{ID: "parent-auto-js", ProjectID: project.ID, Target: "127.0.0.1"}
	request := searchReq{ProjectID: project.ID, AutoJS: true, Probe: true, Concurrency: 1}
	run, seeds, err := server.enqueueProjectAutoJSIntel(entry, request, []*models.Asset{results[0].ToAsset()})
	if err != nil {
		t.Fatal(err)
	}
	if run.ID < 1 || seeds != 1 || run.Trigger != autoProjectJSTrigger || run.SourceRunID != entry.ID {
		t.Fatalf("automatic run=%+v seeds=%d", run, seeds)
	}
	completed := waitJSIntelRun(t, project.ID, run.ID, "done")
	if completed.Status != "done" || completed.Result == "" {
		t.Fatalf("automatic run did not complete: %+v", completed)
	}
	second, secondSeeds, err := server.enqueueProjectAutoJSIntel(entry, request, []*models.Asset{results[0].ToAsset()})
	if err != nil || second.ID != run.ID || secondSeeds != 1 {
		t.Fatalf("idempotent enqueue: run=%+v seeds=%d err=%v", second, secondSeeds, err)
	}
	runs, err := core.ListProjectJSRuns(project.ID)
	if err != nil || len(runs) != 1 {
		t.Fatalf("automatic run duplicated: runs=%+v err=%v", runs, err)
	}
	if _, err := core.UpdateProject(project.ID, project.Name, project.Type, project.Description, "paused"); err != nil {
		t.Fatal(err)
	}
	pausedEntry := &runEntry{ID: "parent-paused", ProjectID: project.ID, Target: "127.0.0.1"}
	if pausedRun, pausedSeeds, pausedErr := server.enqueueProjectAutoJSIntel(pausedEntry, request, []*models.Asset{results[0].ToAsset()}); pausedErr == nil || pausedRun.ID != 0 || pausedSeeds != 0 {
		t.Fatalf("paused project auto run=%+v seeds=%d err=%v", pausedRun, pausedSeeds, pausedErr)
	}
}
