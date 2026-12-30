package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
)

func setupJSIntelTestServer(t *testing.T) (*server, *http.ServeMux) {
	t.Helper()
	dir := t.TempDir()
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(workingDir) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	srv := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5)}
	mux := http.NewServeMux()
	srv.registerProjectRoutes(mux)
	return srv, mux
}

func waitJSIntelRun(t *testing.T, projectID, runID int, statuses ...string) core.ProjectJSRun {
	t.Helper()
	wanted := make(map[string]struct{}, len(statuses))
	for _, status := range statuses {
		wanted[status] = struct{}{}
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		run, err := core.GetProjectJSRun(projectID, runID)
		if err == nil {
			if _, ok := wanted[run.Status]; ok {
				return run
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	run, err := core.GetProjectJSRun(projectID, runID)
	t.Fatalf("run did not reach %v: run=%+v err=%v", statuses, run, err)
	return core.ProjectJSRun{}
}

func TestJSIntelAsyncLifecycleCancelRetryAndSyncCompatibility(t *testing.T) {
	srv, mux := setupJSIntelTestServer(t)
	project, err := core.CreateProject("Async SRC", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}

	var block atomic.Bool
	var delayed atomic.Bool
	started := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			if delayed.Load() {
				time.Sleep(120 * time.Millisecond)
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<script src="/app.js"></script>`)
		case "/block":
			select {
			case started <- struct{}{}:
			default:
			}
			if block.Load() {
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "complete")
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/users?id=7")`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()
	var detachedRun core.ProjectJSRun

	t.Run("202 polling survives request disconnect", func(t *testing.T) {
		delayed.Store(true)
		payload, _ := json.Marshal(map[string]any{
			"project_id": project.ID, "name": "detached", "seeds": []string{target.URL + "/slow"},
			"max_depth": 1, "max_pages": 5, "concurrency": 1, "timeout_sec": 2,
			"hard_timeout_sec": 5, "same_host_only": true, "async": true,
		})
		requestContext, disconnect := context.WithCancel(context.Background())
		request := httptest.NewRequest(http.MethodPost, "/api/js-intel/run", bytes.NewReader(payload)).WithContext(requestContext)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusAccepted {
			t.Fatalf("async submit status=%d body=%s", response.Code, response.Body.String())
		}
		var submitted struct {
			Run projectJSRunView `json:"run"`
		}
		decodeProjectAPIResponse(t, response, &submitted)
		disconnect()
		completed := waitJSIntelRun(t, project.ID, submitted.Run.ID, "done")
		detachedRun = completed
		if completed.ProgressCompleted != 2 || completed.ProgressTotal != 2 || completed.StartedAt == nil || completed.FinishedAt == nil {
			t.Fatalf("unexpected completed progress: %+v", completed)
		}
		status := projectAPIRequest(t, mux, http.MethodGet,
			"/api/js-intel/status?project_id="+strconv.Itoa(project.ID)+"&run_id="+strconv.Itoa(completed.ID), nil)
		if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"completed":2`) {
			t.Fatalf("status response=%d %s", status.Code, status.Body.String())
		}
		files := projectAPIRequest(t, mux, http.MethodGet,
			fmt.Sprintf("/api/projects/%d/js-runs/%d/javascript?page=1&page_size=10", project.ID, completed.ID), nil)
		if files.Code != http.StatusOK || !strings.Contains(files.Body.String(), "/app.js") {
			t.Fatalf("structured JavaScript response=%d %s", files.Code, files.Body.String())
		}
		routes := projectAPIRequest(t, mux, http.MethodGet,
			fmt.Sprintf("/api/projects/%d/js-runs/%d/routes?page=1&page_size=10", project.ID, completed.ID), nil)
		if routes.Code != http.StatusOK || !strings.Contains(routes.Body.String(), "/api/users") {
			t.Fatalf("structured route response=%d %s", routes.Code, routes.Body.String())
		}
		delayed.Store(false)
	})

	var cancelledRun core.ProjectJSRun
	t.Run("explicit cancel and retry create a new attempt", func(t *testing.T) {
		block.Store(true)
		response := projectAPIRequest(t, mux, http.MethodPost, "/api/js-intel/run", map[string]any{
			"project_id": project.ID, "name": "cancel me", "seeds": []string{target.URL + "/block"},
			"max_pages": 2, "concurrency": 1, "timeout_sec": 20,
			"hard_timeout_sec": 20, "same_host_only": true, "async": true,
		})
		if response.Code != http.StatusAccepted {
			t.Fatalf("cancel submit status=%d body=%s", response.Code, response.Body.String())
		}
		var submitted struct {
			Run projectJSRunView `json:"run"`
		}
		decodeProjectAPIResponse(t, response, &submitted)
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("blocking crawl did not start")
		}
		cancelResponse := projectAPIRequest(t, mux, http.MethodPost,
			fmt.Sprintf("/api/js-intel/cancel?project_id=%d&run_id=%d", project.ID, submitted.Run.ID), nil)
		if cancelResponse.Code != http.StatusAccepted {
			t.Fatalf("cancel status=%d body=%s", cancelResponse.Code, cancelResponse.Body.String())
		}
		cancelledRun = waitJSIntelRun(t, project.ID, submitted.Run.ID, "cancelled")
		if !strings.Contains(cancelledRun.Error, "canceled") {
			t.Fatalf("cancelled run missing reason: %+v", cancelledRun)
		}

		block.Store(false)
		retry := projectAPIRequest(t, mux, http.MethodPost,
			fmt.Sprintf("/api/js-intel/retry?project_id=%d&run_id=%d", project.ID, cancelledRun.ID), nil)
		if retry.Code != http.StatusAccepted {
			t.Fatalf("retry status=%d body=%s", retry.Code, retry.Body.String())
		}
		var retried struct {
			Run projectJSRunView `json:"run"`
		}
		decodeProjectAPIResponse(t, retry, &retried)
		finished := waitJSIntelRun(t, project.ID, retried.Run.ID, "done")
		if finished.RetryOf == nil || *finished.RetryOf != cancelledRun.ID || finished.Attempt != cancelledRun.Attempt+1 {
			t.Fatalf("retry lineage missing: previous=%+v retry=%+v", cancelledRun, finished)
		}
		diff := projectAPIRequest(t, mux, http.MethodGet,
			fmt.Sprintf("/api/projects/%d/js-diff?base=%d&target=%d", project.ID, detachedRun.ID, finished.ID), nil)
		if diff.Code != http.StatusOK || !strings.Contains(diff.Body.String(), `"files"`) || !strings.Contains(diff.Body.String(), `"routes"`) {
			t.Fatalf("JS diff response=%d %s", diff.Code, diff.Body.String())
		}
	})

	t.Run("omitted async retains synchronous 200 contract", func(t *testing.T) {
		response := projectAPIRequest(t, mux, http.MethodPost, "/api/js-intel/run", map[string]any{
			"project_id": project.ID, "seeds": []string{target.URL + "/app.js"},
			"max_pages": 2, "concurrency": 1, "timeout_sec": 2,
			"hard_timeout_sec": 5, "same_host_only": true,
		})
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"result"`) {
			t.Fatalf("sync response=%d %s", response.Code, response.Body.String())
		}
	})

	t.Run("hard timeout reaches failed terminal state", func(t *testing.T) {
		block.Store(true)
		response := projectAPIRequest(t, mux, http.MethodPost, "/api/js-intel/run", map[string]any{
			"project_id": project.ID, "name": "timeout", "seeds": []string{target.URL + "/block"},
			"max_pages": 2, "concurrency": 1, "timeout_sec": 10,
			"hard_timeout_sec": 1, "same_host_only": true, "async": true,
		})
		var submitted struct {
			Run projectJSRunView `json:"run"`
		}
		decodeProjectAPIResponse(t, response, &submitted)
		failed := waitJSIntelRun(t, project.ID, submitted.Run.ID, "failed")
		if !strings.Contains(failed.Error, "deadline exceeded") {
			t.Fatalf("hard timeout reason=%q", failed.Error)
		}
		block.Store(false)
	})

	_ = srv
}

func TestJSIntelInnerCrawlDeadlineIsNotReportedDone(t *testing.T) {
	_, mux := setupJSIntelTestServer(t)
	project, err := core.CreateProject("Inner deadline", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer target.Close()
	response := projectAPIRequest(t, mux, http.MethodPost, "/api/js-intel/run", map[string]any{
		"project_id": project.ID, "seeds": []string{target.URL}, "max_pages": 1,
		"concurrency": 1, "timeout_sec": 3, "hard_timeout_sec": 5, "crawl_duration_sec": 1,
		"same_host_only": true,
	})
	if response.Code != http.StatusOK {
		t.Fatalf("unexpected synchronous response: status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Run       projectJSRunView `json:"run"`
		Truncated bool             `json:"truncated"`
	}
	decodeProjectAPIResponse(t, response, &body)
	if body.Run.Status != "failed" || !body.Truncated || !strings.Contains(body.Run.Error, "crawl duration limit") {
		t.Fatalf("inner deadline must remain visible: status=%s truncated=%v error=%s", body.Run.Status, body.Truncated, body.Run.Error)
	}
}

func TestJSIntelRecoveryUsesPageCheckpointsAndRejectsRedactedCredentials(t *testing.T) {
	srv, mux := setupJSIntelTestServer(t)
	project, err := core.CreateProject("Recovery SRC", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	requests := map[string]int{}
	var sawReplacementCookie atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		if r.Header.Get("Cookie") == "session=fresh" {
			sawReplacementCookie.Store(true)
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch("/api/recovered")`)
	}))
	defer target.Close()

	requestConfig := jscrawlReq{
		Seeds: []string{target.URL + "/"}, MaxDepth: 1, MaxPages: 5,
		Concurrency: 1, TimeoutSec: 2, HardTimeoutSec: 5, SameHostOnly: true,
	}
	configJSON, _ := json.Marshal(requestConfig)
	seedsJSON, _ := json.Marshal(requestConfig.Seeds)
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{
		ProjectID: project.ID, Name: "recover", Seeds: string(seedsJSON),
		Config: string(configJSON), Status: "running", Attempt: 1,
		ProgressCompleted: 999, ProgressTotal: 1500,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := jscrawl.PageCheckpoint{
		Page: &jscrawl.Page{
			URL: target.URL + "/", Source: "seed", Depth: 0, Status: http.StatusOK,
			ContentType: "text/html", References: []string{target.URL + "/app.js"},
		},
		Completed: 1, Scheduled: 2, CurrentURL: target.URL + "/",
	}
	checkpointJSON, _ := json.Marshal(checkpoint)
	if err := core.SaveProjectJSPageCheckpoint(project.ID, run.ID, checkpoint.Page.URL, checkpointJSON); err != nil {
		t.Fatal(err)
	}

	redactedConfig := requestConfig
	redactedConfig.Cookie = "[redacted]"
	redactedConfigJSON, _ := json.Marshal(redactedConfig)
	redacted, err := core.SaveProjectJSRun(core.ProjectJSRun{
		ProjectID: project.ID, Name: "needs credentials", Seeds: string(seedsJSON),
		Config: string(redactedConfigJSON),
		Status: "queued", Attempt: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv.recoverJSIntelJobs()
	completed := waitJSIntelRun(t, project.ID, run.ID, "done")
	failed := waitJSIntelRun(t, project.ID, redacted.ID, "failed")
	mu.Lock()
	rootRequests, appRequests := requests["/"], requests["/app.js"]
	mu.Unlock()
	if completed.ProgressCompleted != 2 || rootRequests != 0 || appRequests != 1 {
		t.Fatalf("resume refetched completed URL or lost descendants: run=%+v root=%d app=%d", completed, rootRequests, appRequests)
	}
	if !strings.Contains(failed.Error, "[redacted]") || !strings.Contains(failed.Error, "retry manually") {
		t.Fatalf("redacted recovery failure is unclear: %+v", failed)
	}

	credentialRetry := projectAPIRequest(t, mux, http.MethodPost,
		fmt.Sprintf("/api/js-intel/retry?project_id=%d&run_id=%d", project.ID, redacted.ID),
		map[string]any{"cookie": "session=fresh"})
	if credentialRetry.Code != http.StatusAccepted {
		t.Fatalf("replacement credential retry status=%d body=%s", credentialRetry.Code, credentialRetry.Body.String())
	}
	var credentialSubmitted struct {
		Run projectJSRunView `json:"run"`
	}
	decodeProjectAPIResponse(t, credentialRetry, &credentialSubmitted)
	credentialDone := waitJSIntelRun(t, project.ID, credentialSubmitted.Run.ID, "done")
	credentialStored, err := core.GetProjectJSRun(project.ID, credentialDone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !sawReplacementCookie.Load() || strings.Contains(credentialStored.Config, "session=fresh") || !strings.Contains(credentialStored.Config, "[redacted]") {
		t.Fatalf("replacement credential execution/redaction failed: saw=%v config=%s", sawReplacementCookie.Load(), credentialStored.Config)
	}

	// A manual retry carries successful checkpoints to the new run, while an
	// errored checkpoint would be fetched again.
	retrySource, err := core.SaveProjectJSRun(core.ProjectJSRun{
		ProjectID: project.ID, Name: "retry checkpoint", Seeds: string(seedsJSON),
		Config: string(configJSON), Status: "failed", Error: "interrupted", Attempt: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.SaveProjectJSPageCheckpoint(project.ID, retrySource.ID, checkpoint.Page.URL, checkpointJSON); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	requests = map[string]int{}
	mu.Unlock()
	retryResponse := projectAPIRequest(t, mux, http.MethodPost,
		fmt.Sprintf("/api/js-intel/retry?project_id=%d&run_id=%d", project.ID, retrySource.ID), nil)
	if retryResponse.Code != http.StatusAccepted {
		t.Fatalf("checkpoint retry status=%d body=%s", retryResponse.Code, retryResponse.Body.String())
	}
	var retried struct {
		Run projectJSRunView `json:"run"`
	}
	decodeProjectAPIResponse(t, retryResponse, &retried)
	retryDone := waitJSIntelRun(t, project.ID, retried.Run.ID, "done")
	mu.Lock()
	rootRequests, appRequests = requests["/"], requests["/app.js"]
	mu.Unlock()
	if retryDone.RetryOf == nil || *retryDone.RetryOf != retrySource.ID || rootRequests != 0 || appRequests != 1 {
		t.Fatalf("retry did not reuse successful checkpoint: run=%+v root=%d app=%d", retryDone, rootRequests, appRequests)
	}
}

func TestJSIntelStoresPayloadLargerThanFourMiB(t *testing.T) {
	_, mux := setupJSIntelTestServer(t)
	project, err := core.CreateProject("Large JS SRC", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	for index := 0; index < 1250; index++ {
		path := fmt.Sprintf("/route-%04d-%s", index, strings.Repeat("x", 3350))
		fmt.Fprintf(&body, `<a href="%s">route</a>`, path)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body.String())
	}))
	defer target.Close()

	response := projectAPIRequest(t, mux, http.MethodPost, "/api/js-intel/run", map[string]any{
		"project_id": project.ID, "name": "large", "seeds": []string{target.URL},
		"max_depth": 1, "max_pages": 1, "max_body_mb": 6, "concurrency": 1,
		"timeout_sec": 5, "hard_timeout_sec": 15, "same_host_only": true,
	})
	if response.Code != http.StatusOK {
		t.Fatalf("large run status=%d body-prefix=%s", response.Code, response.Body.String()[:min(len(response.Body.String()), 1000)])
	}
	var decoded struct {
		Run projectJSRunView `json:"run"`
	}
	decodeProjectAPIResponse(t, response, &decoded)
	stored, err := core.GetProjectJSRun(project.ID, decoded.Run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Result) <= 4<<20 || !json.Valid([]byte(stored.Result)) {
		t.Fatalf("large payload was not transparently restored: bytes=%d", len(stored.Result))
	}
	detail := projectAPIRequest(t, mux, http.MethodGet,
		fmt.Sprintf("/api/projects/%d/js-runs/%d", project.ID, stored.ID), nil)
	if detail.Code != http.StatusOK || detail.Body.Len() <= 4<<20 {
		t.Fatalf("detail did not prefer compressed payload: status=%d bytes=%d", detail.Code, detail.Body.Len())
	}
	meta := projectAPIRequest(t, mux, http.MethodGet,
		fmt.Sprintf("/api/projects/%d/js-runs/%d?include_result=false", project.ID, stored.ID), nil)
	if meta.Code != http.StatusOK || strings.Contains(meta.Body.String(), `"result"`) {
		t.Fatalf("metadata detail loaded result: status=%d bytes=%d body-prefix=%s", meta.Code, meta.Body.Len(), meta.Body.String()[:min(meta.Body.Len(), 200)])
	}
}

func TestJSIntelWorkersSerializePerProjectAndAllowTwoProjects(t *testing.T) {
	srv, mux := setupJSIntelTestServer(t)
	firstProject, err := core.CreateProject("Worker Gate A", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	secondProject, err := core.CreateProject("Worker Gate B", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}

	type releaseGate struct {
		once sync.Once
		ch   chan struct{}
	}
	gates := map[string]*releaseGate{
		"/first":  {ch: make(chan struct{})},
		"/queued": {ch: make(chan struct{})},
		"/third":  {ch: make(chan struct{})},
		"/other":  {ch: make(chan struct{})},
	}
	release := func(path string) { gates[path].once.Do(func() { close(gates[path].ch) }) }
	t.Cleanup(func() {
		for path := range gates {
			release(path)
		}
	})

	started := make(chan string, len(gates))
	var active atomic.Int32
	var maximum atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		for {
			observed := maximum.Load()
			if current <= observed || maximum.CompareAndSwap(observed, current) {
				break
			}
		}
		started <- r.URL.Path
		<-gates[r.URL.Path].ch
		active.Add(-1)
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch("/api/worker-gate")`)
	}))
	defer target.Close()

	submit := func(projectID int, path string) core.ProjectJSRun {
		t.Helper()
		body := jsIntelRunRequest{
			ProjectID: projectID, Name: path, Async: true,
			jscrawlReq: jscrawlReq{
				Seeds: []string{target.URL + path}, MaxPages: 1, MaxDepth: 1,
				Concurrency: 1, TimeoutSec: 5, HardTimeoutSec: 5, SameHostOnly: true,
			},
		}
		prepared, prepareErr := prepareJSIntelRun(body)
		if prepareErr != nil {
			t.Fatal(prepareErr)
		}
		run, saveErr := core.SaveProjectJSRun(core.ProjectJSRun{
			ProjectID: projectID, Name: prepared.name, Seeds: prepared.seedsJSON,
			Config: prepared.storedConfig, Status: "queued", Attempt: 1,
		})
		if saveErr != nil {
			t.Fatal(saveErr)
		}
		srv.startJSIntelJob(run, prepared)
		return run
	}
	waitStarted := func(want string) {
		t.Helper()
		select {
		case got := <-started:
			if got != want {
				t.Fatalf("worker started %q, want %q", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("worker %q did not start", want)
		}
	}

	first := submit(firstProject.ID, "/first")
	waitStarted("/first")
	queued := submit(firstProject.ID, "/queued")
	other := submit(secondProject.ID, "/other")
	waitStarted("/other")
	if state := waitJSIntelRun(t, firstProject.ID, queued.ID, "queued"); state.StartedAt != nil {
		t.Fatalf("same-project worker consumed execution time while queued: %+v", state)
	}
	if maximum.Load() != 2 {
		t.Fatalf("global worker concurrency=%d, want 2", maximum.Load())
	}

	cancelResponse := projectAPIRequest(t, mux, http.MethodPost,
		fmt.Sprintf("/api/js-intel/cancel?project_id=%d&run_id=%d", firstProject.ID, queued.ID), nil)
	if cancelResponse.Code != http.StatusAccepted {
		t.Fatalf("queued cancel status=%d body=%s", cancelResponse.Code, cancelResponse.Body.String())
	}
	waitJSIntelRun(t, firstProject.ID, queued.ID, "cancelled")
	select {
	case unexpected := <-started:
		t.Fatalf("cancelled queued worker reached network: %s", unexpected)
	case <-time.After(100 * time.Millisecond):
	}

	third := submit(firstProject.ID, "/third")
	release("/first")
	waitStarted("/third")
	release("/third")
	release("/other")
	waitJSIntelRun(t, firstProject.ID, first.ID, "done")
	waitJSIntelRun(t, firstProject.ID, third.ID, "done")
	waitJSIntelRun(t, secondProject.ID, other.ID, "done")
	if maximum.Load() > maxConcurrentJSIntelWorkers {
		t.Fatalf("worker concurrency exceeded limit: %d", maximum.Load())
	}
}
