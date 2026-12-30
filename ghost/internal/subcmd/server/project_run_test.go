package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/source"
)

func TestHandleRunAssociatesSessionWithProject(t *testing.T) {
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
	project, err := core.CreateProject("Project Run", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{
		cfg: &config.Config{}, store: newRunStore(5), dbReady: true,
		sources: map[string]source.Source{}, portscanJobs: map[string]*portscanJob{},
	}
	payload, _ := json.Marshal(map[string]any{
		"project_id": project.ID, "target": "example.com",
		"sources": []string{"test-nonexistent-source"}, "timeout": 1,
	})
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(payload)))
	if response.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var started struct {
		ID        string `json:"id"`
		ProjectID int    `json:"project_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if started.ID == "" || started.ProjectID != project.ID {
		t.Fatalf("start response=%+v", started)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		entry, ok := srv.store.get(started.ID)
		if !ok {
			t.Fatal("run missing from store")
		}
		entry.mu.Lock()
		status := entry.Status
		entry.mu.Unlock()
		if status != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("run did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	page, err := core.ListProjectSessions(project.ID, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ProjectID == nil || *page.Items[0].ProjectID != project.ID {
		t.Fatalf("project sessions=%+v", page)
	}

	result := httptest.NewRecorder()
	srv.handleResult(result, httptest.NewRequest(http.MethodGet, "/api/result?id="+started.ID, nil))
	if result.Code != http.StatusOK || !bytes.Contains(result.Body.Bytes(), []byte(`"project_id":`)) {
		t.Fatalf("result status=%d body=%s", result.Code, result.Body.String())
	}
}

func TestHandleRunRejectsUnknownProject(t *testing.T) {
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
	srv := &server{cfg: &config.Config{}, store: newRunStore(1), dbReady: true}
	payload := []byte(`{"project_id":999999,"target":"example.com"}`)
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(payload)))
	if response.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHandleRunRejectsAutoJSWithoutProject(t *testing.T) {
	srv := &server{cfg: &config.Config{}, store: newRunStore(1)}
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewBufferString(`{"target":"example.com","auto_js":true}`)))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHandleRunAutoJSProbesAndQueuesProjectIntelligence(t *testing.T) {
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
	project, err := core.CreateProject("Automatic JS", "bug_bounty", "", "active")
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
			_, _ = w.Write([]byte(`<script src="/auto.js"></script>`))
		case "/auto.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch("/api/from-auto-run")`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	srv := &server{
		cfg: &config.Config{}, store: newRunStore(5), dbReady: true,
		sources: map[string]source.Source{}, portscanJobs: map[string]*portscanJob{}, jsJobs: map[string]*jsIntelJob{},
	}
	payload, _ := json.Marshal(map[string]any{
		"project_id": project.ID, "target": target.URL, "auto_js": true,
		"sources": []string{"test-nonexistent-source"}, "timeout": 10,
	})
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(payload)))
	if response.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var started struct {
		ID     string `json:"id"`
		Probe  bool   `json:"probe"`
		AutoJS bool   `json:"auto_js"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if started.ID == "" || !started.Probe || !started.AutoJS {
		t.Fatalf("automatic start response=%+v", started)
	}
	deadline := time.Now().Add(12 * time.Second)
	var autoRunID int
	for time.Now().Before(deadline) {
		entry, ok := srv.store.get(started.ID)
		if !ok {
			t.Fatal("run missing from store")
		}
		view := entry.snapshotJSON()
		if view.Status != "running" {
			if view.AutoJSError != "" {
				t.Fatalf("automatic JS queue failed: %s", view.AutoJSError)
			}
			autoRunID = view.AutoJSRunID
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if autoRunID < 1 {
		t.Fatal("parent run completed without automatic JS run")
	}
	resultResponse := httptest.NewRecorder()
	srv.handleResult(resultResponse, httptest.NewRequest(http.MethodGet, "/api/result?id="+started.ID, nil))
	var parentResult struct {
		AutoJS      bool   `json:"auto_js"`
		AutoJSRunID int    `json:"auto_js_run_id"`
		AutoJSSeeds int    `json:"auto_js_seeds"`
		AutoJSError string `json:"auto_js_error"`
	}
	if err := json.Unmarshal(resultResponse.Body.Bytes(), &parentResult); err != nil {
		t.Fatal(err)
	}
	if resultResponse.Code != http.StatusOK || !parentResult.AutoJS || parentResult.AutoJSRunID != autoRunID || parentResult.AutoJSSeeds != 1 || parentResult.AutoJSError != "" {
		t.Fatalf("parent automatic JS result status=%d payload=%+v", resultResponse.Code, parentResult)
	}
	completed := waitJSIntelRun(t, project.ID, autoRunID, "done")
	if completed.Trigger != autoProjectJSTrigger || completed.SourceRunID != started.ID {
		t.Fatalf("automatic JS provenance=%+v", completed)
	}
}
