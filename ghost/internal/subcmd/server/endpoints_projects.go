package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
)

const projectRequestBodyLimit = 8 << 20

var projectStatuses = map[string]struct{}{
	"active": {}, "paused": {}, "archived": {},
}

var projectScopeTypes = map[string]struct{}{
	"root_domain": {}, "icp": {}, "company": {}, "keyword": {}, "exclude": {},
}

type projectWriteRequest struct {
	Name        *string `json:"name"`
	Type        *string `json:"type"`
	ProjectType *string `json:"project_type"`
	Region      *string `json:"region"`
	Description *string `json:"description"`
	Status      *string `json:"status"`
}

type projectScopeRequest struct {
	ScopeType string `json:"scope_type"`
	Value     string `json:"value"`
	Note      string `json:"note"`
}

type projectScopeReplaceRequest struct {
	Scopes []projectScopeRequest `json:"scopes"`
}

type jsIntelRunRequest struct {
	jscrawlReq
	ProjectID int    `json:"project_id"`
	Name      string `json:"name"`
	Async     bool   `json:"async,omitempty"`
}

type projectJSRunView struct {
	ID          int        `json:"id"`
	ProjectID   int        `json:"project_id"`
	Name        string     `json:"name"`
	Seeds       any        `json:"seeds"`
	Config      any        `json:"config"`
	Result      any        `json:"result,omitempty"`
	Status      string     `json:"status"`
	Error       string     `json:"error,omitempty"`
	Completed   int        `json:"completed"`
	Total       int        `json:"total"`
	CurrentURL  string     `json:"current_url,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	RetryOf     *int       `json:"retry_of,omitempty"`
	Attempt     int        `json:"attempt"`
	Trigger     string     `json:"trigger"`
	SourceRunID string     `json:"source_run_id,omitempty"`
	BatchIndex  int        `json:"batch_index"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

func (s *server) registerProjectRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/projects", s.handleProjects)
	mux.HandleFunc("/api/projects/", s.handleProjectResource)
	mux.HandleFunc("/api/js-intel/run", s.handleJSIntelRun)
	mux.HandleFunc("/api/js-intel/status", s.handleJSIntelStatus)
	mux.HandleFunc("/api/history/status", s.handleHistoryStatus)
	mux.HandleFunc("/api/js-intel/cancel", s.handleJSIntelCancel)
	mux.HandleFunc("/api/js-intel/retry", s.handleJSIntelRetry)
	mux.HandleFunc("/api/js-intel/push-history", s.handleHistoricalJSPush)
	mux.HandleFunc("/api/js-intel/push-checkpoints", s.handleJSCheckpointPush)
	mux.HandleFunc("/api/js-intel/push-saved", s.handleSavedJSPush)
	mux.HandleFunc("/api/js-intel/finalize-saved", s.handleFinalizeSavedJS)
	s.registerUserRoutes(mux)
}

func (s *server) projectDBAvailable(w http.ResponseWriter) bool {
	if s.dbReady {
		return true
	}
	writeError(w, http.StatusServiceUnavailable, "project db not initialized")
	return false
}

func decodeProjectJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, projectRequestBodyLimit)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return fmt.Errorf("request body too large")
		}
		return fmt.Errorf("invalid JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("request body must contain one JSON value")
	}
	return nil
}

func parseProjectPage(r *http.Request) (int, int, error) {
	page, pageSize := 1, 30
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return 0, 0, fmt.Errorf("invalid page")
		}
		page = value
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("page_size")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return 0, 0, fmt.Errorf("invalid page_size")
		}
		if value > 200 {
			value = 200
		}
		pageSize = value
	}
	return page, pageSize, nil
}

func normalizeProjectStatus(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if _, ok := projectStatuses[value]; !ok {
		return "", fmt.Errorf("status must be active, paused, or archived")
	}
	return value, nil
}

func normalizeProjectType(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return "", fmt.Errorf("type must contain 1-64 characters")
	}
	if hasControlCharacter(value) {
		return "", fmt.Errorf("type contains control characters")
	}
	return value, nil
}

func normalizeProjectName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return "", fmt.Errorf("name must contain 1-128 characters")
	}
	if hasControlCharacter(value) {
		return "", fmt.Errorf("name contains control characters")
	}
	return value, nil
}

func hasControlCharacter(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return true
		}
	}
	return false
}

func projectRequestType(body projectWriteRequest, fallback string) (string, error) {
	if body.Type != nil && body.ProjectType != nil && strings.TrimSpace(*body.Type) != strings.TrimSpace(*body.ProjectType) {
		return "", fmt.Errorf("type and project_type conflict")
	}
	value := fallback
	if body.Type != nil {
		value = *body.Type
	} else if body.ProjectType != nil {
		value = *body.ProjectType
	}
	return normalizeProjectType(value)
}

func validateProjectWrite(body projectWriteRequest, current *core.Project) (string, string, string, string, error) {
	name, projectType, description, status := "", "general", "", "active"
	if current != nil {
		name, projectType, description, status = current.Name, current.Type, current.Description, current.Status
	}
	if body.Name != nil {
		name = *body.Name
	}
	var err error
	if name, err = normalizeProjectName(name); err != nil {
		return "", "", "", "", err
	}
	if projectType, err = projectRequestType(body, projectType); err != nil {
		return "", "", "", "", err
	}
	if body.Description != nil {
		description = strings.TrimSpace(*body.Description)
	}
	if len(description) > 4096 || strings.IndexByte(description, 0) >= 0 {
		return "", "", "", "", fmt.Errorf("description is too long")
	}
	if body.Status != nil {
		status = *body.Status
	}
	if status, err = normalizeProjectStatus(status); err != nil {
		return "", "", "", "", err
	}
	return name, projectType, description, status, nil
}

func writeProjectStorageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrProjectNotFound),
		errors.Is(err, core.ErrProjectScopeNotFound),
		errors.Is(err, core.ErrProjectJSRunNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, core.ErrProjectScopeExists):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "project storage error")
	}
}

func (s *server) handleProjects(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		page, pageSize, err := parseProjectPage(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		region := strings.TrimSpace(r.URL.Query().Get("region"))
		if region != "" {
			if region, err = core.NormalizeProjectRegion(region); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		projects, err := core.ListProjectsPage(page, pageSize, region)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, projects)
	case http.MethodPost:
		var body projectWriteRequest
		if err := decodeProjectJSON(w, r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		name, projectType, description, status, err := validateProjectWrite(body, nil)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		region := "domestic"
		if body.Region != nil {
			if region, err = core.NormalizeProjectRegion(*body.Region); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		project, err := core.CreateProject(name, projectType, description, status, region)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, project)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func projectPathParts(path string) (int, []string, error) {
	rest := strings.Trim(strings.TrimPrefix(path, "/api/projects/"), "/")
	if rest == "" {
		return 0, nil, fmt.Errorf("project id required")
	}
	parts := strings.Split(rest, "/")
	id, err := strconv.Atoi(parts[0])
	if err != nil || id < 1 {
		return 0, nil, fmt.Errorf("invalid project id")
	}
	return id, parts[1:], nil
}

func (s *server) handleProjectResource(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	projectID, parts, err := projectPathParts(r.URL.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(parts) == 0 {
		s.handleProjectRecord(w, r, projectID)
		return
	}
	switch parts[0] {
	case "watch":
		s.handleReconWatch(w, r, projectID)
	case "asset-timeline":
		s.handleAssetTimeline(w, r, projectID)
	case "client-archive":
		s.handleClientArchive(w, r, projectID)
	case "scopes":
		s.handleProjectScopes(w, r, projectID, parts[1:])
	case "sessions":
		if len(parts) != 1 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		s.handleProjectSessions(w, r, projectID)
	case "js-runs":
		s.handleProjectJSRuns(w, r, projectID, parts[1:])
	case "js-diff":
		if len(parts) != 1 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		s.handleProjectJSDiff(w, r, projectID)
	case "collect-prep":
		if len(parts) != 1 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		s.handleProjectCollectPrep(w, r, projectID)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (s *server) handleProjectRecord(w http.ResponseWriter, r *http.Request, projectID int) {
	switch r.Method {
	case http.MethodGet:
		project, err := core.GetProject(projectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, project)
	case http.MethodPatch:
		current, err := core.GetProject(projectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		var body projectWriteRequest
		if err := decodeProjectJSON(w, r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.Name == nil && body.Type == nil && body.ProjectType == nil && body.Region == nil && body.Description == nil && body.Status == nil {
			writeError(w, http.StatusBadRequest, "at least one field is required")
			return
		}
		name, projectType, description, status, err := validateProjectWrite(body, &current)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		region := current.Region
		if body.Region != nil {
			if region, err = core.NormalizeProjectRegion(*body.Region); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		updated, err := core.UpdateProject(projectID, name, projectType, description, status, region)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		if err := core.DeleteProject(projectID); err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": projectID})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func normalizeScopeInput(input projectScopeRequest) (core.ProjectScope, error) {
	scopeType := strings.ToLower(strings.TrimSpace(input.ScopeType))
	if _, ok := projectScopeTypes[scopeType]; !ok {
		return core.ProjectScope{}, fmt.Errorf("invalid scope_type")
	}
	value := strings.TrimSpace(input.Value)
	if value == "" || len(value) > 2048 || hasControlCharacter(value) {
		return core.ProjectScope{}, fmt.Errorf("scope value must contain 1-2048 characters")
	}
	// root_domain 必须是真域名。SRC 清单常混入联系邮箱(security@tiktok.com)，
	// 若原样入库会被 subbrute 当根域名去爆破。这里提取邮箱域名部分并校验，
	// 非法直接拒绝，避免脏目标进入采集链路。
	if scopeType == "root_domain" {
		cleaned := core.SanitizeRootDomain(value)
		if cleaned == "" {
			return core.ProjectScope{}, fmt.Errorf("root_domain %q 不是有效域名", value)
		}
		value = cleaned
	}
	note := strings.TrimSpace(input.Note)
	if len(note) > 1024 || strings.IndexByte(note, 0) >= 0 {
		return core.ProjectScope{}, fmt.Errorf("scope note is too long")
	}
	return core.ProjectScope{ScopeType: scopeType, Value: value, Note: note}, nil
}

func (s *server) handleProjectScopes(w http.ResponseWriter, r *http.Request, projectID int, extra []string) {
	if _, err := core.GetProject(projectID); err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if len(extra) > 1 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		if len(extra) != 0 {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		items, err := core.ListProjectScopes(projectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
	case http.MethodPost:
		if len(extra) != 0 {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body projectScopeRequest
		if err := decodeProjectJSON(w, r, &body); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		scope, err := normalizeScopeInput(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		created, err := core.AddProjectScope(projectID, scope)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	case http.MethodPut:
		if len(extra) != 0 {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var raw json.RawMessage
		if err := decodeProjectJSON(w, r, &raw); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var inputs []projectScopeRequest
		if len(raw) > 0 && raw[0] == '[' {
			if err := json.Unmarshal(raw, &inputs); err != nil {
				writeError(w, http.StatusBadRequest, "invalid scopes")
				return
			}
		} else {
			var envelope projectScopeReplaceRequest
			if err := json.Unmarshal(raw, &envelope); err != nil {
				writeError(w, http.StatusBadRequest, "invalid scopes")
				return
			}
			inputs = envelope.Scopes
		}
		scopes := make([]core.ProjectScope, 0, len(inputs))
		if len(inputs) > 50000 {
			writeError(w, http.StatusBadRequest, "too many scopes")
			return
		}
		for _, input := range inputs {
			scope, err := normalizeScopeInput(input)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			scopes = append(scopes, scope)
		}
		replaced, err := core.ReplaceProjectScopes(projectID, scopes)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": replaced, "total": len(replaced)})
	case http.MethodDelete:
		scopeID := 0
		if len(extra) == 1 {
			scopeID, _ = strconv.Atoi(extra[0])
		} else if raw := strings.TrimSpace(r.URL.Query().Get("scope_id")); raw != "" {
			scopeID, _ = strconv.Atoi(raw)
		} else {
			var body struct {
				ScopeID int `json:"scope_id"`
				ID      int `json:"id"`
			}
			if err := decodeProjectJSON(w, r, &body); err == nil {
				scopeID = body.ScopeID
				if scopeID == 0 {
					scopeID = body.ID
				}
			}
		}
		if scopeID < 1 {
			writeError(w, http.StatusBadRequest, "valid scope_id required")
			return
		}
		if err := core.DeleteProjectScope(projectID, scopeID); err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": scopeID})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *server) handleProjectSessions(w http.ResponseWriter, r *http.Request, projectID int) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, err := core.GetProject(projectID); err != nil {
		writeProjectStorageError(w, err)
		return
	}
	page, pageSize, err := parseProjectPage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	result, err := core.ListProjectSessions(projectID, page, pageSize)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func decodeStoredJSON(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	var decoded any
	if json.Unmarshal([]byte(value), &decoded) == nil {
		return decoded
	}
	return value
}

func projectJSRunResponse(run core.ProjectJSRun, includeResult bool) projectJSRunView {
	view := projectJSRunView{
		ID: run.ID, ProjectID: run.ProjectID, Name: run.Name,
		Seeds: decodeStoredJSON(run.Seeds), Config: decodeStoredJSON(run.Config),
		Status: run.Status, Error: run.Error,
		Completed: run.ProgressCompleted, Total: run.ProgressTotal, CurrentURL: run.CurrentURL,
		StartedAt: run.StartedAt, FinishedAt: run.FinishedAt, RetryOf: run.RetryOf, Attempt: run.Attempt,
		Trigger: run.Trigger, SourceRunID: run.SourceRunID, BatchIndex: run.BatchIndex,
		CreatedAt: run.CreatedAt, UpdatedAt: run.UpdatedAt,
	}
	if includeResult {
		view.Result = decodeStoredJSON(run.Result)
	}
	return view
}

func (s *server) handleProjectJSRuns(w http.ResponseWriter, r *http.Request, projectID int, extra []string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, err := core.GetProject(projectID); err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if len(extra) == 0 {
		runs, err := core.ListProjectJSRuns(projectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		items := make([]projectJSRunView, 0, len(runs))
		for _, run := range runs {
			items = append(items, projectJSRunResponse(run, false))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
		return
	}
	if len(extra) < 1 || len(extra) > 2 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	runID, err := strconv.Atoi(extra[0])
	if err != nil || runID < 1 {
		writeError(w, http.StatusBadRequest, "invalid run id")
		return
	}
	if len(extra) == 2 {
		page, pageSize, pageErr := parseProjectPage(r)
		if pageErr != nil {
			writeError(w, http.StatusBadRequest, pageErr.Error())
			return
		}
		switch extra[1] {
		case "javascript":
			result, listErr := core.ListProjectJSFiles(projectID, runID, page, pageSize)
			if listErr != nil {
				writeProjectStorageError(w, listErr)
				return
			}
			writeJSON(w, http.StatusOK, result)
		case "export":
			encoded, info, exportErr := core.ExportProjectJSRunPayload(projectID, runID)
			if exportErr != nil {
				writeProjectStorageError(w, exportErr)
				return
			}
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ghost-js-%d.json.gz"`, runID))
			w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
			w.Header().Set("X-Original-Bytes", strconv.Itoa(info.OriginalSize))
			_, _ = w.Write(encoded)
		case "inline-scripts":
			result, listErr := core.ListProjectJSInlineScripts(projectID, runID, page, pageSize)
			if listErr != nil {
				writeProjectStorageError(w, listErr)
				return
			}
			writeJSON(w, http.StatusOK, result)
		case "routes":
			result, listErr := core.ListProjectJSRoutes(projectID, runID, page, pageSize)
			if listErr != nil {
				writeProjectStorageError(w, listErr)
				return
			}
			writeJSON(w, http.StatusOK, result)
		default:
			writeError(w, http.StatusNotFound, "not found")
		}
		return
	}
	includeResult := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_result")), "false") && r.URL.Query().Get("include_result") != "0"
	var run core.ProjectJSRun
	if includeResult {
		info, infoErr := core.ProjectJSRunPayloadInfo(projectID, runID)
		if infoErr != nil {
			writeProjectStorageError(w, infoErr)
			return
		}
		if info.OriginalSize > 64<<20 {
			run, err = core.GetProjectJSRunMeta(projectID, runID)
			if err != nil {
				writeProjectStorageError(w, err)
				return
			}
			files, fileErr := core.ListProjectJSFiles(projectID, runID, 1, 100)
			if fileErr != nil {
				writeProjectStorageError(w, fileErr)
				return
			}
			routes, routeErr := core.ListProjectJSRoutes(projectID, runID, 1, 100)
			if routeErr != nil {
				writeProjectStorageError(w, routeErr)
				return
			}
			inline, inlineErr := core.ListProjectJSInlineScripts(projectID, runID, 1, 100)
			if inlineErr != nil {
				writeProjectStorageError(w, inlineErr)
				return
			}
			for i := range routes.Items {
				if len(routes.Items[i].Sources) > 5 {
					routes.Items[i].Sources = routes.Items[i].Sources[:5]
				}
			}
			view := projectJSRunResponse(run, false)
			view.Result = map[string]any{"large_result": true, "original_size": info.OriginalSize, "download_url": fmt.Sprintf("/api/projects/%d/js-runs/%d/export", projectID, runID), "stats": map[string]any{"pages_fetched": run.ProgressCompleted}, "javascript": files.Items, "routes": routes.Items, "inline_scripts": inline.Items, "preview_counts": map[string]int{"javascript": files.Total, "routes": routes.Total, "inline_scripts": inline.Total}}
			writeJSON(w, http.StatusOK, view)
			return
		}
		run, err = core.GetProjectJSRun(projectID, runID)
	} else {
		run, err = core.GetProjectJSRunMeta(projectID, runID)
	}
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, projectJSRunResponse(run, includeResult))
}

func (s *server) handleProjectJSDiff(w http.ResponseWriter, r *http.Request, projectID int) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	base, baseErr := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("base")))
	target, targetErr := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("target")))
	if baseErr != nil || targetErr != nil || base < 1 || target < 1 || base == target {
		writeError(w, http.StatusBadRequest, "valid distinct base and target run ids required")
		return
	}
	diff, err := core.DiffProjectJSRuns(projectID, base, target)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, diff)
}

func appendUniqueProjectTarget(targets map[string][]string, seen map[string]map[string]struct{}, scopeType, value string) {
	key := strings.ToLower(strings.TrimSpace(value))
	if key == "" {
		return
	}
	if _, ok := seen[scopeType][key]; ok {
		return
	}
	seen[scopeType][key] = struct{}{}
	targets[scopeType] = append(targets[scopeType], strings.TrimSpace(value))
}

func (s *server) handleProjectCollectPrep(w http.ResponseWriter, r *http.Request, projectID int) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	project, err := core.GetProject(projectID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	scopes, err := core.ListProjectScopes(projectID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	targets := map[string][]string{
		"root_domain": {}, "icp": {}, "company": {}, "keyword": {},
	}
	seen := map[string]map[string]struct{}{
		"root_domain": {}, "icp": {}, "company": {}, "keyword": {},
	}
	excluded := make([]string, 0)
	for _, scope := range scopes {
		if scope.ScopeType == "exclude" {
			excluded = append(excluded, scope.Value)
			continue
		}
		if _, ok := targets[scope.ScopeType]; ok {
			appendUniqueProjectTarget(targets, seen, scope.ScopeType, scope.Value)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id": project.ID,
		"project":    project,
		"targets":    targets,
		"exclude":    excluded,
	})
}

func normalizedProjectJSCrawl(req *jscrawlReq) ([]string, jscrawl.Config, error) {
	seeds := mergeTargets(req.Seeds, req.SeedsCSV)
	for i, seed := range seeds {
		if !strings.HasPrefix(seed, "http://") && !strings.HasPrefix(seed, "https://") {
			seeds[i] = "https://" + seed
		}
	}
	if len(seeds) == 0 {
		return nil, jscrawl.Config{}, fmt.Errorf("seeds required")
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	return seeds, jscrawl.Config{
		DynamicBrowser:       req.DynamicBrowser,
		FollowDocumentLinks:  req.FollowDocumentLinks,
		DiscoverApplications: req.DiscoverApplications, ParseAPIDocs: req.ParseAPIDocs, FollowDiscovered: req.FollowDiscovered,
		Seeds: seeds, MaxDepth: req.MaxDepth, MaxPages: req.MaxPages,
		Concurrency:  req.Concurrency,
		Timeout:      time.Duration(maxInt(req.TimeoutSec, 0)) * time.Second,
		MaxBodyBytes: int64(req.MaxBodyMB) * 1024 * 1024,
		SameHostOnly: req.SameHostOnly, AllowExternalJS: req.AllowExternalJS,
		MaxInlineScripts: req.MaxInlineScripts,
		FollowRedirects:  req.FollowRedirects, UserAgent: req.UserAgent,
		Headers: req.Headers, Cookie: req.Cookie, Proxy: req.Proxy,
		KnownFiles: req.KnownFiles, FetchSourceMaps: req.FetchSourceMaps,
		ExtractForms: req.ExtractForms, ExcludePatterns: req.ExcludePatterns,
		IncludeHosts: req.IncludeHosts, MaxRetries: req.MaxRetries,
		RatePerSecond: req.RatePerSecond, MatchRegex: req.MatchRegex,
		ExtensionMatch: req.ExtensionMatch, ExtensionFilter: req.ExtensionFilter,
		FieldScope: req.FieldScope, IgnoreQueryParams: req.IgnoreQueryParams,
		CrawlDurationSec:  req.CrawlDurationSec,
		UseExternalKatana: req.UseExternalKatana, KatanaBin: req.KatanaBin,
		HeadlessKatana: req.HeadlessKatana, UseAST: jscrawlUseAST(req.UseAST),
	}, nil
}

func redactedJSCrawlRequest(req jscrawlReq) jscrawlReq {
	redacted := req
	if redacted.Cookie != "" {
		redacted.Cookie = "[redacted]"
	}
	if len(redacted.Headers) > 0 {
		redacted.Headers = make(map[string]string, len(req.Headers))
		for key := range req.Headers {
			redacted.Headers[key] = "[redacted]"
		}
	}
	if parsed, err := url.Parse(redacted.Proxy); err == nil {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.Fragment = ""
		redacted.Proxy = parsed.String()
	}
	return redacted
}

func (s *server) handleJSIntelRun(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body jsIntelRunRequest
	if err := decodeProjectJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.submitJSIntelRun(w, r, body)
}
