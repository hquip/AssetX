package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func projectAPIRequest(t *testing.T, handler http.Handler, method, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(method, path, &body)
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeProjectAPIResponse(t *testing.T, response *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode status=%d body=%s: %v", response.Code, response.Body.String(), err)
	}
}

func TestProjectEndpointsLifecycle(t *testing.T) {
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

	unavailable := &server{}
	unavailableMux := http.NewServeMux()
	unavailable.registerProjectRoutes(unavailableMux)
	if response := projectAPIRequest(t, unavailableMux, http.MethodGet, "/api/projects", nil); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status=%d body=%s", response.Code, response.Body.String())
	}

	srv := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5)}
	mux := http.NewServeMux()
	srv.registerProjectRoutes(mux)

	var project core.Project
	t.Run("project CRUD and paging", func(t *testing.T) {
		response := projectAPIRequest(t, mux, http.MethodPost, "/api/projects", map[string]any{
			"name": "Example SRC", "project_type": "bug_bounty",
			"description": "authorized target inventory", "status": "active",
		})
		if response.Code != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
		}
		decodeProjectAPIResponse(t, response, &project)
		if project.ID < 1 || project.Type != "bug_bounty" || project.Status != "active" {
			t.Fatalf("unexpected project: %+v", project)
		}

		response = projectAPIRequest(t, mux, http.MethodGet, "/api/projects?page=1&page_size=10", nil)
		var page core.ProjectPage
		decodeProjectAPIResponse(t, response, &page)
		if response.Code != http.StatusOK || page.Total != 1 || len(page.Items) != 1 {
			t.Fatalf("unexpected page: status=%d page=%+v", response.Code, page)
		}

		response = projectAPIRequest(t, mux, http.MethodPatch, "/api/projects/"+strconv.Itoa(project.ID), map[string]any{
			"name": "Example SRC 2026", "status": "paused",
		})
		decodeProjectAPIResponse(t, response, &project)
		if response.Code != http.StatusOK || project.Name != "Example SRC 2026" || project.Status != "paused" {
			t.Fatalf("unexpected patch: status=%d project=%+v", response.Code, project)
		}

		response = projectAPIRequest(t, mux, http.MethodGet, "/api/projects/"+strconv.Itoa(project.ID), nil)
		var detail core.Project
		decodeProjectAPIResponse(t, response, &detail)
		if response.Code != http.StatusOK || detail.ID != project.ID {
			t.Fatalf("unexpected detail: status=%d project=%+v", response.Code, detail)
		}

		invalid := projectAPIRequest(t, mux, http.MethodPost, "/api/projects", map[string]any{"name": "   "})
		if invalid.Code != http.StatusBadRequest {
			t.Fatalf("blank project status=%d body=%s", invalid.Code, invalid.Body.String())
		}
	})

	var scopeIDs map[string]int
	t.Run("scope management and passive collection preparation", func(t *testing.T) {
		base := "/api/projects/" + strconv.Itoa(project.ID) + "/scopes"
		response := projectAPIRequest(t, mux, http.MethodPost, base, map[string]any{
			"scope_type": "root_domain", "value": "Example.COM.", "note": "primary",
		})
		if response.Code != http.StatusCreated {
			t.Fatalf("add scope status=%d body=%s", response.Code, response.Body.String())
		}
		duplicate := projectAPIRequest(t, mux, http.MethodPost, base, map[string]any{
			"scope_type": "root_domain", "value": "example.com",
		})
		if duplicate.Code != http.StatusConflict {
			t.Fatalf("duplicate status=%d body=%s", duplicate.Code, duplicate.Body.String())
		}

		response = projectAPIRequest(t, mux, http.MethodPut, base, map[string]any{"scopes": []map[string]any{
			{"scope_type": "root_domain", "value": "example.com"},
			{"scope_type": "icp", "value": "京ICP备10000000号"},
			{"scope_type": "company", "value": "示例科技有限公司"},
			{"scope_type": "keyword", "value": "example product"},
			{"scope_type": "keyword", "value": "temporary"},
			{"scope_type": "exclude", "value": "out.example.com"},
		}})
		if response.Code != http.StatusOK {
			t.Fatalf("replace scopes status=%d body=%s", response.Code, response.Body.String())
		}
		var replaced struct {
			Items []core.ProjectScope `json:"items"`
			Total int                 `json:"total"`
		}
		decodeProjectAPIResponse(t, response, &replaced)
		if replaced.Total != 6 {
			t.Fatalf("unexpected replacement: %+v", replaced)
		}
		scopeIDs = make(map[string]int)
		for _, scope := range replaced.Items {
			scopeIDs[scope.Value] = scope.ID
		}

		response = projectAPIRequest(t, mux, http.MethodDelete, base+"?scope_id="+strconv.Itoa(scopeIDs["temporary"]), nil)
		if response.Code != http.StatusOK {
			t.Fatalf("delete scope status=%d body=%s", response.Code, response.Body.String())
		}
		response = projectAPIRequest(t, mux, http.MethodGet, base, nil)
		var listed struct {
			Items []core.ProjectScope `json:"items"`
			Total int                 `json:"total"`
		}
		decodeProjectAPIResponse(t, response, &listed)
		if listed.Total != 5 {
			t.Fatalf("unexpected scopes: %+v", listed)
		}

		prepPath := "/api/projects/" + strconv.Itoa(project.ID) + "/collect-prep"
		response = projectAPIRequest(t, mux, http.MethodPost, prepPath, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("collect prep status=%d body=%s", response.Code, response.Body.String())
		}
		var prep struct {
			ProjectID int                 `json:"project_id"`
			Targets   map[string][]string `json:"targets"`
			Exclude   []string            `json:"exclude"`
		}
		decodeProjectAPIResponse(t, response, &prep)
		if prep.ProjectID != project.ID || len(prep.Targets["root_domain"]) != 1 || prep.Targets["root_domain"][0] != "example.com" {
			t.Fatalf("unexpected collection prep: %+v", prep)
		}
		if len(prep.Targets["icp"]) != 1 || len(prep.Targets["company"]) != 1 || len(prep.Targets["keyword"]) != 1 || len(prep.Exclude) != 1 {
			t.Fatalf("missing classified prep targets: %+v", prep)
		}
	})

	t.Run("project sessions are paged independently", func(t *testing.T) {
		asset := models.NewAsset().WithHost("app.example.com").WithSource("test")
		sessionID, err := core.SaveSessionForProject(
			project.ID, "project collection", "example.com", "example.com",
			[]*models.Asset{asset}, map[string]any{"mode": "smart"},
		)
		if err != nil {
			t.Fatal(err)
		}
		path := "/api/projects/" + strconv.Itoa(project.ID) + "/sessions?page=1&page_size=10"
		response := projectAPIRequest(t, mux, http.MethodGet, path, nil)
		var page core.SessionPage
		decodeProjectAPIResponse(t, response, &page)
		if response.Code != http.StatusOK || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != sessionID {
			t.Fatalf("unexpected project sessions: status=%d page=%+v", response.Code, page)
		}
		if page.Items[0].ProjectID == nil || *page.Items[0].ProjectID != project.ID {
			t.Fatalf("project relation missing: %+v", page.Items[0])
		}
	})

	var runID int
	t.Run("JS intelligence runs persist structured results and redact config", func(t *testing.T) {
		var sawAuthorization, sawCookie bool
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "Bearer top-secret" {
				sawAuthorization = true
			}
			if strings.Contains(r.Header.Get("Cookie"), "session=secret-cookie") {
				sawCookie = true
			}
			if r.URL.Path == "/app.js" {
				w.Header().Set("Content-Type", "application/javascript")
				_, _ = w.Write([]byte(`fetch("/api/users"); const ws = "wss://example.com/socket";`))
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><script src="/app.js"></script></html>`))
		}))
		defer target.Close()

		response := projectAPIRequest(t, mux, http.MethodPost, "/api/js-intel/run", map[string]any{
			"project_id": project.ID, "name": "portal JS", "seeds": []string{target.URL},
			"max_depth": 1, "max_pages": 10, "concurrency": 2, "timeout_sec": 2,
			"hard_timeout_sec": 10, "same_host_only": true,
			"headers": map[string]string{"Authorization": "Bearer top-secret"},
			"cookie":  "session=secret-cookie",
			"use_ast": true,
		})
		if response.Code != http.StatusOK {
			t.Fatalf("JS run status=%d body=%s", response.Code, response.Body.String())
		}
		var runResponse struct {
			Run    projectJSRunView `json:"run"`
			Result map[string]any   `json:"result"`
		}
		decodeProjectAPIResponse(t, response, &runResponse)
		runID = runResponse.Run.ID
		if runID < 1 || runResponse.Run.Status != "done" || runResponse.Result["pages"] == nil {
			t.Fatalf("unexpected JS run: %+v", runResponse)
		}
		if !sawAuthorization || !sawCookie {
			t.Fatalf("crawler did not receive runtime credentials: authorization=%v cookie=%v", sawAuthorization, sawCookie)
		}
		stored, err := core.GetProjectJSRun(project.ID, runID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stored.Config, "top-secret") || strings.Contains(stored.Config, "secret-cookie") {
			t.Fatalf("stored config leaked credentials: %s", stored.Config)
		}
		if !strings.Contains(stored.Config, "[redacted]") || stored.Result == "" {
			t.Fatalf("stored run missing redaction or result: %+v", stored)
		}

		base := "/api/projects/" + strconv.Itoa(project.ID) + "/js-runs"
		listResponse := projectAPIRequest(t, mux, http.MethodGet, base, nil)
		var list struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		}
		decodeProjectAPIResponse(t, listResponse, &list)
		if list.Total != 1 || len(list.Items) != 1 {
			t.Fatalf("unexpected run list: %+v", list)
		}
		if _, exists := list.Items[0]["result"]; exists {
			t.Fatalf("run list should omit large results: %+v", list.Items[0])
		}

		detailResponse := projectAPIRequest(t, mux, http.MethodGet, base+"/"+strconv.Itoa(runID), nil)
		var detail map[string]any
		decodeProjectAPIResponse(t, detailResponse, &detail)
		if detailResponse.Code != http.StatusOK || detail["result"] == nil {
			t.Fatalf("run detail missing result: status=%d detail=%+v", detailResponse.Code, detail)
		}

		legacyBody := map[string]any{
			"seeds": []string{target.URL}, "max_depth": 1, "max_pages": 5,
			"timeout_sec": 2, "hard_timeout_sec": 10, "same_host_only": true,
		}
		legacyResponse := projectAPIRequest(t, http.HandlerFunc(srv.handleActiveJSCrawl), http.MethodPost, "/api/active/jscrawl", legacyBody)
		if legacyResponse.Code != http.StatusOK {
			t.Fatalf("legacy jscrawl compatibility status=%d body=%s", legacyResponse.Code, legacyResponse.Body.String())
		}
	})

	t.Run("project deletion invalidates nested resources", func(t *testing.T) {
		path := "/api/projects/" + strconv.Itoa(project.ID)
		response := projectAPIRequest(t, mux, http.MethodDelete, path, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("delete project status=%d body=%s", response.Code, response.Body.String())
		}
		response = projectAPIRequest(t, mux, http.MethodGet, path, nil)
		if response.Code != http.StatusNotFound {
			t.Fatalf("deleted project status=%d body=%s", response.Code, response.Body.String())
		}
		if _, err := core.GetProjectJSRun(project.ID, runID); !errors.Is(err, core.ErrProjectNotFound) {
			t.Fatalf("nested JS run still addressable: %v", err)
		}
	})
}

func TestJSCrawlUseASTDefaultsOnAndCanBeDisabled(t *testing.T) {
	if !jscrawlUseAST(nil) {
		t.Fatal("omitted use_ast must default to true")
	}
	disabled := false
	if jscrawlUseAST(&disabled) {
		t.Fatal("explicit use_ast=false was ignored")
	}
	enabled := true
	if !jscrawlUseAST(&enabled) {
		t.Fatal("explicit use_ast=true was ignored")
	}
}
