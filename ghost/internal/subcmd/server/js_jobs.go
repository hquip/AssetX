package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

type jsIntelJob struct {
	projectID int
	runID     int
	cancel    context.CancelFunc
}

type preparedJSIntelRun struct {
	resumeRunID  int
	body         jsIntelRunRequest
	project      core.Project
	name         string
	seeds        []string
	seedsJSON    string
	storedConfig string
	cfg          jscrawl.Config
}

type jsIntelExecutionResult struct {
	Run          core.ProjectJSRun
	Result       *jscrawl.Result
	DurationMS   int64
	Truncated    bool
	AssetXIngest assetXIngestSummary
	HaEReport    haeReportSummary
}

const maxConcurrentJSIntelWorkers = 2

func jsIntelJobKey(projectID, runID int) string {
	return strconv.Itoa(projectID) + ":" + strconv.Itoa(runID)
}

func (s *server) putJSIntelJob(job *jsIntelJob) {
	if job == nil {
		return
	}
	s.jsJobsMu.Lock()
	if s.jsJobs == nil {
		s.jsJobs = make(map[string]*jsIntelJob)
	}
	s.jsJobs[jsIntelJobKey(job.projectID, job.runID)] = job
	s.jsJobsMu.Unlock()
}

func (s *server) getJSIntelJob(projectID, runID int) (*jsIntelJob, bool) {
	s.jsJobsMu.Lock()
	defer s.jsJobsMu.Unlock()
	job, ok := s.jsJobs[jsIntelJobKey(projectID, runID)]
	return job, ok
}

func (s *server) removeJSIntelJob(job *jsIntelJob) {
	if job == nil {
		return
	}
	s.jsJobsMu.Lock()
	key := jsIntelJobKey(job.projectID, job.runID)
	if current := s.jsJobs[key]; current == job {
		delete(s.jsJobs, key)
	}
	s.jsJobsMu.Unlock()
}

func prepareJSIntelRun(body jsIntelRunRequest) (preparedJSIntelRun, error) {
	if body.ProjectID < 1 {
		return preparedJSIntelRun{}, fmt.Errorf("valid project_id required")
	}
	project, err := core.GetProject(body.ProjectID)
	if err != nil {
		return preparedJSIntelRun{}, err
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "JavaScript intelligence"
	}
	if len(name) > 128 || hasControlCharacter(name) {
		return preparedJSIntelRun{}, fmt.Errorf("name is too long")
	}
	seeds, cfg, err := normalizedProjectJSCrawl(&body.jscrawlReq)
	if err != nil {
		return preparedJSIntelRun{}, err
	}
	if len(body.HistoricalSnapshots) > 0 || (body.DiscoverApplications != nil && *body.DiscoverApplications) || (body.ParseAPIDocs != nil && *body.ParseAPIDocs) {
		_, policy, scopeErr := loadProjectAutoJSPolicy(body.ProjectID)
		if scopeErr != nil {
			return preparedJSIntelRun{}, scopeErr
		}
		cfg.DiscoveryRoots = append([]string(nil), policy.roots...)
		if policy.webScope != nil {
			cfg.AllowURL = policy.webScope.allowed
		}
		cfg.ExcludePatterns = append(cfg.ExcludePatterns, policy.patterns...)
	}
	seedsJSON, err := json.Marshal(seeds)
	if err != nil {
		return preparedJSIntelRun{}, fmt.Errorf("encode seeds: %w", err)
	}
	storedConfig, err := json.Marshal(redactedJSCrawlRequest(body.jscrawlReq))
	if err != nil {
		return preparedJSIntelRun{}, fmt.Errorf("invalid crawl config")
	}
	return preparedJSIntelRun{
		body: body, project: project, name: name, seeds: seeds,
		seedsJSON: string(seedsJSON), storedConfig: string(storedConfig), cfg: cfg,
	}, nil
}

func (s *server) submitJSIntelRun(w http.ResponseWriter, r *http.Request, body jsIntelRunRequest) {
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		if errors.Is(err, core.ErrProjectNotFound) {
			writeProjectStorageError(w, err)
		} else {
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{
		ProjectID: prepared.body.ProjectID, Name: prepared.name,
		Seeds: prepared.seedsJSON, Config: prepared.storedConfig,
		Status: "queued", Attempt: 1,
	})
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if prepared.body.Async {
		s.startJSIntelJob(run, prepared)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"run":        projectJSRunResponse(run, false),
			"status_url": "/api/js-intel/status?project_id=" + strconv.Itoa(run.ProjectID) + "&run_id=" + strconv.Itoa(run.ID),
		})
		return
	}

	ctx, cancel := s.jsCrawlNetworkCtx(r, prepared.body.HardTimeoutSec, prepared.body.Proxy)
	defer cancel()
	execution, err := s.executeJSIntelRun(ctx, run, prepared)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":           projectJSRunResponse(execution.Run, true),
		"result":        execution.Result,
		"duration_ms":   execution.DurationMS,
		"truncated":     execution.Truncated,
		"assetx_ingest": execution.AssetXIngest,
		"hae_report":    execution.HaEReport,
	})
}

func (s *server) detachedJSIntelContext(parent context.Context, req jscrawlReq) (context.Context, context.CancelFunc) {
	request, _ := http.NewRequestWithContext(parent, http.MethodPost, "http://ghost.local/api/js-intel/run", nil)
	return s.jsCrawlNetworkCtx(request, req.HardTimeoutSec, req.Proxy)
}

func (s *server) jsIntelWorkerSlots(projectID int) (chan struct{}, chan struct{}) {
	s.jsScheduleMu.Lock()
	defer s.jsScheduleMu.Unlock()
	if s.jsGlobalSlot == nil {
		s.jsGlobalSlot = make(chan struct{}, maxConcurrentJSIntelWorkers)
	}
	if s.jsProjectSlot == nil {
		s.jsProjectSlot = make(map[int]chan struct{})
	}
	projectSlot := s.jsProjectSlot[projectID]
	if projectSlot == nil {
		projectSlot = make(chan struct{}, 1)
		s.jsProjectSlot[projectID] = projectSlot
	}
	return s.jsGlobalSlot, projectSlot
}

// acquireJSIntelWorker keeps automatic current-site and Wayback jobs for one
// project serial while still allowing two independent projects to progress.
// The execution timeout starts only after a worker slot is acquired.
func (s *server) acquireJSIntelWorker(ctx context.Context, projectID int) (func(), error) {
	globalSlot, projectSlot := s.jsIntelWorkerSlots(projectID)
	select {
	case projectSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case globalSlot <- struct{}{}:
		return func() {
			<-globalSlot
			<-projectSlot
		}, nil
	case <-ctx.Done():
		<-projectSlot
		return nil, ctx.Err()
	}
}

func (s *server) startJSIntelJob(run core.ProjectJSRun, prepared preparedJSIntelRun) {
	if len(prepared.body.HistoricalSnapshots) > 0 {
		config := s.buildRunnerConfigOpts([]string{"urlscan"}, 0, false)
		if options, ok := config.SourceConfigs["urlscan"].(map[string]any); ok {
			key, _ := options["key"].(string)
			if key == "" {
				if keys, ok := options["keys"].([]string); ok && len(keys) > 0 {
					key = keys[0]
				}
				if keys, ok := options["keys"].([]any); ok && len(keys) > 0 {
					key, _ = keys[0].(string)
				}
			}
			prepared.cfg.ArchiveKeys = map[string]string{"urlscan": key}
		}
	}
	queueCtx, cancel := context.WithCancel(context.Background())
	job := &jsIntelJob{projectID: run.ProjectID, runID: run.ID, cancel: cancel}
	s.putJSIntelJob(job)
	go func() {
		defer cancel()
		defer s.removeJSIntelJob(job)
		defer func() {
			if recovered := recover(); recovered != nil {
				s.markJSIntelJobFailed(run.ProjectID, run.ID, fmt.Sprintf("JavaScript job panic: %v", recovered))
			}
		}()
		if _, err := s.executeJSIntelRun(queueCtx, run, prepared); err != nil {
			log.Printf("[js-intel] run %d persistence failed: %v", run.ID, err)
			s.markJSIntelJobFailed(run.ProjectID, run.ID, err.Error())
		}
	}()
}

func (s *server) markJSIntelJobStopped(projectID, runID int, cause error) {
	run, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil || (run.Status != "queued" && run.Status != "running") {
		return
	}
	run.Status = "failed"
	if errors.Is(cause, context.Canceled) {
		run.Status = "cancelled"
	}
	if cause != nil {
		run.Error = cause.Error()
	}
	finishedAt := time.Now().UTC()
	run.FinishedAt = &finishedAt
	if _, saveErr := core.SaveProjectJSRun(run); saveErr != nil {
		log.Printf("[js-intel] mark queued run %d stopped: %v", runID, saveErr)
	}
}

func (s *server) markJSIntelJobFailed(projectID, runID int, reason string) {
	run, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil || (run.Status != "queued" && run.Status != "running") {
		return
	}
	run.Status = "failed"
	run.Error = strings.TrimSpace(reason)
	finishedAt := time.Now().UTC()
	run.FinishedAt = &finishedAt
	if _, saveErr := core.SaveProjectJSRun(run); saveErr != nil {
		log.Printf("[js-intel] mark run %d failed: %v", runID, saveErr)
	}
}

func (s *server) executeJSIntelRun(ctx context.Context, run core.ProjectJSRun, prepared preparedJSIntelRun) (jsIntelExecutionResult, error) {
	// Every entry point, including synchronous requests and recon rounds, must
	// reserve the same slots before restoring a large checkpoint set.
	release, err := s.acquireJSIntelWorker(ctx, run.ProjectID)
	if err != nil {
		s.markJSIntelJobStopped(run.ProjectID, run.ID, err)
		return jsIntelExecutionResult{Run: run}, err
	}
	defer release()
	if prepared.resumeRunID > 0 {
		resume, err := loadJSIntelResumeWithNavigation(run.ProjectID, prepared.resumeRunID, prepared.cfg.FollowDocumentLinks, prepared.body.RetryTransientOnly)
		if err != nil {
			return jsIntelExecutionResult{Run: run}, err
		}
		prepared.cfg.Resume = resume
		run.ProgressCompleted, run.ProgressTotal = len(resume.Pages), len(resume.Pages)
		run.CurrentURL = ""
	}
	executionCtx, cancel := s.detachedJSIntelContext(ctx, prepared.body.jscrawlReq)
	defer cancel()
	return s.executeJSIntelRunReserved(executionCtx, run, prepared)
}

func (s *server) executeJSIntelRunReserved(ctx context.Context, run core.ProjectJSRun, prepared preparedJSIntelRun) (jsIntelExecutionResult, error) {
	started := time.Now()
	run.Status = "running"
	run.Error = ""
	run.FinishedAt = nil
	if run.StartedAt == nil {
		startedAt := started.UTC()
		run.StartedAt = &startedAt
	}
	updated, err := core.SaveProjectJSRun(run)
	if err != nil {
		return jsIntelExecutionResult{}, err
	}
	run = updated
	cfg := prepared.cfg
	finishCheckpointDelivery := s.startJSCheckpointDelivery(run, prepared)
	defer finishCheckpointDelivery()
	s.prepareHaECrawl(ctx, &cfg)
	cfg.OnPageCheckpoint = func(checkpoint jscrawl.PageCheckpoint) {
		payload, marshalErr := json.Marshal(checkpoint)
		if marshalErr != nil {
			log.Printf("[js-intel] marshal checkpoint run=%d url=%s: %v", run.ID, checkpoint.CurrentURL, marshalErr)
			return
		}
		checkpointKey := checkpoint.Page.URL
		if checkpoint.Page.Historical {
			identity := checkpoint.Page.URL + "\x00" + checkpoint.Page.ArchiveDigest + "\x00" + checkpoint.Page.SnapshotURL
			checkpointKey = fmt.Sprintf("wayback:%x", sha256.Sum256([]byte(identity)))
		}
		if saveErr := core.SaveProjectJSPageCheckpoint(run.ProjectID, run.ID, checkpointKey, payload); saveErr != nil {
			log.Printf("[js-intel] save checkpoint run=%d url=%s: %v", run.ID, checkpoint.CurrentURL, saveErr)
		}
	}
	cfg.OnProgress = func(progress jscrawl.Progress) {
		if _, progressErr := core.UpdateProjectJSRunProgress(run.ProjectID, run.ID, progress.Completed, progress.Scheduled, progress.CurrentURL); progressErr != nil {
			log.Printf("[js-intel] save progress run=%d: %v", run.ID, progressErr)
		}
	}

	historical := len(prepared.body.HistoricalSnapshots) > 0
	var result *jscrawl.Result
	if historical {
		result = jscrawl.CrawlHistorical(ctx, cfg, prepared.body.HistoricalSnapshots)
	} else {
		result = jscrawl.Crawl(ctx, cfg)
	}
	finishCheckpointDelivery()
	terminalStatus, terminalError := "done", ""
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		terminalStatus, terminalError = "cancelled", ctx.Err().Error()
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		terminalStatus, terminalError = "failed", ctx.Err().Error()
	case result.StopReason == "deadline_exceeded":
		terminalStatus, terminalError = "failed", "crawl duration limit exceeded"
	case result.StopReason == "canceled":
		terminalStatus, terminalError = "cancelled", context.Canceled.Error()
	}
	archiveFailures := 0
	archiveSummary := jscrawl.ArchiveFailureSummary{}
	if historical {
		terminalStatus, terminalError, archiveSummary = historicalJSOutcome(result.Pages, terminalStatus, terminalError)
		archiveFailures = archiveSummary.Permission + archiveSummary.Unavailable + archiveSummary.Temporary + archiveSummary.Other
	}
	payload, marshalErr := json.Marshal(result)
	if marshalErr != nil {
		if historical {
			s.markJSIntelJobFailed(run.ProjectID, run.ID, "encode historical JavaScript result: "+marshalErr.Error())
			return jsIntelExecutionResult{Run: run, Result: result}, marshalErr
		}
		terminalStatus, terminalError = "failed", marshalErr.Error()
		payload = json.RawMessage(`{"seeds":[],"pages":[],"stats":{},"duration_ms":0}`)
	}
	if historical || len(result.Pages) > 1000 {
		// Publish only after the complete archive result is durable. Keep the
		// run running until delivery has succeeded or entered the outbox.
		saveErr := core.SaveProjectJSRunPayload(run.ProjectID, run.ID, payload)
		if saveErr != nil {
			s.markJSIntelJobFailed(run.ProjectID, run.ID, "persist historical JavaScript result: "+saveErr.Error())
			return jsIntelExecutionResult{Run: run, Result: result}, fmt.Errorf("persist historical JavaScript result: %w", saveErr)
		}
	}
	ingestStatus := "done"
	if terminalStatus != "done" {
		ingestStatus = "failed"
	}
	assetXIngest := assetXIngestSummary{}
	haeReport := haeReportSummary{}
	{
		observedAt := time.Now().UTC()
		assets := jsAssetsForAssetX(result, observedAt)
		found := len(result.Pages)
		metadata := map[string]any{
			"ghost_project_id": run.ProjectID, "ghost_js_run_id": run.ID,
			"ghost_source_run_id": run.SourceRunID, "entrypoint": "js-intel",
			"execution_status": terminalStatus, "execution_error": terminalError,
			"partial_results": terminalStatus != "done" && len(result.Pages) > 0,
		}
		if historical {
			assets = historicalJSAssetsForAssetX(result, prepared, observedAt)
			found = len(assets)
			metadata["historical"] = true
			metadata["analysis_mode"] = "archive"
			metadata["archive_snapshot_count"] = len(result.Pages)
			metadata["archive_fetch_failures"] = archiveFailures
			metadata["archive_failure_summary"] = archiveSummary
			metadata["archive_retryable"] = archiveSummary.Retryable
			metadata["partial_results"] = archiveFailures > 0 || terminalStatus != "done"
		}
		request := hae.IngestRequest{
			Vendor: prepared.project.Name,
			Task:   assetXTask(assetXJSRunExtID(run), prepared.name, strings.Join(prepared.seeds, ","), ingestStatus, found, metadata),
			Assets: assets,
		}
		if !historical && len(result.Pages) > 1000 {
			assetXIngest = s.queueSavedJSDelivery(run, payload, request, observedAt)
		} else {
			assetXIngest = s.ingestAssetX(request)
		}
		reportResult := result
		if historical {
			reportResult = historicalRuleReportResult(result, assets, false)
		}
		if historical || len(result.Pages) <= 1000 {
			haeReport = s.reportHaECrawl(reportResult, metadata)
		}
	}
	completed, completeErr := core.CompleteProjectJSRun(
		run.ProjectID, run.ID, terminalStatus, terminalError, payload, structuredJSResult(result),
	)
	if completeErr != nil {
		failed := run
		if latest, latestErr := core.GetProjectJSRun(run.ProjectID, run.ID); latestErr == nil {
			failed = latest
		}
		failed.Status = "failed"
		failed.Error = "persist JavaScript result: " + completeErr.Error()
		failed.Result = ""
		finishedAt := time.Now().UTC()
		failed.FinishedAt = &finishedAt
		if saved, saveErr := core.SaveProjectJSRun(failed); saveErr == nil {
			completed = saved
		} else {
			log.Printf("[js-intel] mark run %d failed after persistence error: %v", run.ID, saveErr)
		}
		return jsIntelExecutionResult{
			Run: completed, Result: result, DurationMS: time.Since(started).Milliseconds(),
			Truncated: ctx.Err() != nil || result.StopReason != "", AssetXIngest: assetXIngest, HaEReport: haeReport,
		}, completeErr
	}
	return jsIntelExecutionResult{
		Run: completed, Result: result, DurationMS: time.Since(started).Milliseconds(),
		Truncated: ctx.Err() != nil || result.StopReason != "", AssetXIngest: assetXIngest, HaEReport: haeReport,
	}, nil
}

func historicalJSOutcome(pages []*jscrawl.Page, status, reason string) (string, string, jscrawl.ArchiveFailureSummary) {
	summary := jscrawl.SummarizeArchiveFailures(pages)
	if status != "done" {
		return status, reason, summary
	}
	switch {
	case summary.Temporary > 0:
		status, reason = "failed", fmt.Sprintf("historical archive requests incomplete: %d temporary failures; retry resumes saved successful snapshots", summary.Temporary)
	case summary.Permission > 0:
		status, reason = "failed", fmt.Sprintf("historical archive access denied: %d responses require permission; automatic retry is suspended until credentials change", summary.Permission)
	case len(pages) > 0 && summary.Successful == 0 && summary.Unavailable == len(pages):
		status, reason = "failed", fmt.Sprintf("historical archive snapshots unavailable: %d records were not found or removed; automatic retry is not scheduled", summary.Unavailable)
	case len(pages) > 0 && summary.Successful == 0:
		status, reason = "failed", "all historical archive snapshots failed to load"
	}
	return status, reason, summary
}

func structuredJSResult(result *jscrawl.Result) core.ProjectJSStructuredResult {
	structured := core.ProjectJSStructuredResult{}
	if result == nil {
		return structured
	}
	builtinSeen := make(map[string]struct{})
	for _, page := range result.Pages {
		if page == nil {
			continue
		}
		structured.Pages = append(structured.Pages, core.ProjectJSPage{
			URL: page.URL, Source: page.Source, Depth: page.Depth, HTTPStatus: page.Status,
			ContentType: page.ContentType, BodyLength: page.BodyLen, BodySHA256: page.BodySHA256,
			Error: page.Err, DurationMS: page.DurationMS,
		})
		for _, match := range page.Matches {
			if match == nil {
				continue
			}
			builtinSeen[match.Rule+"\x00"+match.Value] = struct{}{}
			structured.Findings = append(structured.Findings, core.ProjectJSFinding{
				SourceURL: page.URL, Engine: "builtin", Type: match.Type, Rule: match.Rule,
				DisplayValue: match.Value, Severity: match.Severity, Method: match.Method,
			})
		}
		for _, match := range page.HaEMatches {
			structured.Findings = append(structured.Findings, core.ProjectJSFinding{
				SourceURL: page.URL, Engine: "hae", Type: "hae", RuleKey: match.RuleKey,
				Group: match.Group, Rule: match.Name, DisplayValue: match.MatchedValue,
				Scope: match.Scope, Protected: match.Protected,
			})
		}
	}
	for _, file := range result.JavaScript {
		if file == nil {
			continue
		}
		structured.Files = append(structured.Files, core.ProjectJSFile{
			URL: file.URL, Source: file.Source, Depth: file.Depth, HTTPStatus: file.Status,
			ContentType: file.ContentType, BodyLength: file.BodyLen, BodySHA256: file.BodySHA256,
			SourceMapURL: file.SourceMapURL, EndpointCount: file.EndpointCount,
			BuiltinMatches: file.BuiltinMatches, HaEMatches: file.HaEMatches,
			ReferenceCount: file.ReferenceCount, IsKey: file.IsKey, KeyScore: file.KeyScore,
			Reasons: append([]string(nil), file.Reasons...),
		})
	}
	for _, inline := range result.InlineScripts {
		if inline == nil {
			continue
		}
		structured.InlineScripts = append(structured.InlineScripts, core.ProjectJSInlineScript{
			PageURL: inline.PageURL, ScriptIndex: inline.Index, Type: inline.Type,
			BodyLength: inline.BodyLen, BodySHA256: inline.BodySHA256,
			EndpointCount: inline.EndpointCount, BuiltinMatches: inline.BuiltinMatches,
			HaEMatches: inline.HaEMatches, IsKey: inline.IsKey, KeyScore: inline.KeyScore,
			Reasons: append([]string(nil), inline.Reasons...),
		})
	}
	for _, route := range result.Routes {
		if route == nil {
			continue
		}
		structured.Routes = append(structured.Routes, core.ProjectJSRoute{
			Value: route.Value, Kind: route.Kind, Methods: append([]string(nil), route.Methods...),
			Sources: append([]string(nil), route.Sources...), Rules: append([]string(nil), route.Rules...),
			Parameters: append([]string(nil), route.Parameters...),
		})
		for _, parameter := range route.Parameters {
			structured.Parameters = append(structured.Parameters, core.ProjectJSParameter{
				Name: parameter, Scope: "route", Owner: route.Value,
			})
		}
	}
	for _, sourceMap := range result.SourceMaps {
		if sourceMap == nil {
			continue
		}
		structured.SourceMaps = append(structured.SourceMaps, core.ProjectJSSourceMap{
			URL: sourceMap.URL, Version: sourceMap.Version, File: sourceMap.File,
			Sources: append([]string(nil), sourceMap.Sources...), HasContent: sourceMap.HasContent,
			BytesRecovered: sourceMap.BytesRecovered, SecretsInContent: sourceMap.SecretsInContent,
		})
	}
	for _, parameter := range result.Parameters {
		structured.Parameters = append(structured.Parameters, core.ProjectJSParameter{Name: parameter, Scope: "global"})
	}
	// Aggregate-only findings are produced by SourceMap sourcesContent. Page
	// findings were already added above, so only retain unseen values here.
	for _, match := range result.Secrets {
		if match == nil {
			continue
		}
		key := match.Rule + "\x00" + match.Value
		if _, ok := builtinSeen[key]; ok {
			continue
		}
		structured.Findings = append(structured.Findings, core.ProjectJSFinding{
			Engine: "builtin", Type: match.Type, Rule: match.Rule,
			DisplayValue: match.Value, Severity: match.Severity, Method: match.Method,
			Scope: "source_map",
		})
	}
	return structured
}

func parseJSIntelRunIDs(r *http.Request) (int, int, error) {
	projectID, projectErr := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("project_id")))
	runID, runErr := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("run_id")))
	if projectErr != nil || runErr != nil || projectID < 1 || runID < 1 {
		return 0, 0, fmt.Errorf("valid project_id and run_id required")
	}
	return projectID, runID, nil
}

func (s *server) handleJSIntelStatus(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	projectID, runID, err := parseJSIntelRunIDs(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	run, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, projectJSRunResponse(run, false))
}

func (s *server) handleJSIntelCancel(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	projectID, runID, err := parseJSIntelRunIDs(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	run, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if run.Status != "queued" && run.Status != "running" {
		writeError(w, http.StatusConflict, "JavaScript run is already terminal")
		return
	}
	job, ok := s.getJSIntelJob(projectID, runID)
	if !ok {
		writeError(w, http.StatusConflict, "JavaScript run is not active in this process")
		return
	}
	job.cancel()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"run": projectJSRunResponse(run, false), "cancel_requested": true,
	})
}

func (s *server) handleJSIntelRetry(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	projectID, runID, err := parseJSIntelRunIDs(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	previous, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if previous.Status != "failed" && previous.Status != "cancelled" {
		writeError(w, http.StatusConflict, "only failed or cancelled JavaScript runs can be retried")
		return
	}
	body, err := retryJSIntelRequest(r, previous, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		if errors.Is(err, core.ErrProjectNotFound) {
			writeProjectStorageError(w, err)
		} else {
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if jsIntelRequestHasCredentialPlaceholder(prepared.body.jscrawlReq) {
		writeError(w, http.StatusBadRequest, "stored crawl config contains [redacted] credentials; provide replacement headers and cookie")
		return
	}
	retryOf := previous.ID
	attempt := previous.Attempt + 1
	if attempt < 2 {
		attempt = 2
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{
		ProjectID: projectID, Name: prepared.name, Seeds: prepared.seedsJSON,
		Config: prepared.storedConfig, Status: "queued", RetryOf: &retryOf, Attempt: attempt,
		Trigger: "retry", SourceRunID: previous.SourceRunID, BatchIndex: previous.BatchIndex,
	})
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	copyErr := core.VisitProjectJSPageCheckpoints(projectID, runID, func(stored core.ProjectJSPageCheckpoint) error {
		var checkpoint jscrawl.PageCheckpoint
		if err := json.Unmarshal(stored.Checkpoint, &checkpoint); err != nil {
			return err
		}
		if !reusableJSRetryPage(checkpoint.Page, body.RetryTransientOnly) {
			return nil
		}
		return core.SaveProjectJSPageCheckpoint(projectID, run.ID, stored.PageURL, stored.Checkpoint)
	})
	if copyErr != nil {
		s.markJSIntelJobFailed(projectID, run.ID, "copy retry checkpoint: "+copyErr.Error())
		writeProjectStorageError(w, copyErr)
		return
	}
	prepared.resumeRunID = run.ID
	s.startJSIntelJob(run, prepared)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"run":        projectJSRunResponse(run, false),
		"status_url": "/api/js-intel/status?project_id=" + strconv.Itoa(projectID) + "&run_id=" + strconv.Itoa(run.ID),
	})
}

func jsIntelRequestHasCredentialPlaceholder(req jscrawlReq) bool {
	if strings.TrimSpace(req.Cookie) == "[redacted]" {
		return true
	}
	for _, value := range req.Headers {
		if strings.TrimSpace(value) == "[redacted]" {
			return true
		}
	}
	return false
}

func retryJSIntelRequest(r *http.Request, previous core.ProjectJSRun, resetRetryPolicy ...bool) (jsIntelRunRequest, error) {
	base := make(map[string]any)
	if err := json.Unmarshal([]byte(previous.Config), &base); err != nil {
		return jsIntelRunRequest{}, fmt.Errorf("stored crawl config is invalid")
	}
	if len(resetRetryPolicy) > 0 && resetRetryPolicy[0] {
		delete(base, "retry_transient_only")
	}
	var seeds []string
	if err := json.Unmarshal([]byte(previous.Seeds), &seeds); err != nil {
		return jsIntelRunRequest{}, fmt.Errorf("stored crawl seeds are invalid")
	}
	base["seeds"] = seeds
	delete(base, "seeds_csv")
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, projectRequestBodyLimit+1))
		if err != nil {
			return jsIntelRunRequest{}, fmt.Errorf("read retry request: %w", err)
		}
		if len(raw) > projectRequestBodyLimit {
			return jsIntelRunRequest{}, fmt.Errorf("request body too large")
		}
		if strings.TrimSpace(string(raw)) != "" {
			var override map[string]any
			if err := json.Unmarshal(raw, &override); err != nil {
				return jsIntelRunRequest{}, fmt.Errorf("invalid JSON: %w", err)
			}
			for key, value := range override {
				base[key] = value
			}
		}
	}
	base["project_id"] = previous.ProjectID
	if _, ok := base["name"]; !ok {
		base["name"] = previous.Name
	}
	base["async"] = true
	encoded, err := json.Marshal(base)
	if err != nil {
		return jsIntelRunRequest{}, fmt.Errorf("encode retry request: %w", err)
	}
	var body jsIntelRunRequest
	if err := json.Unmarshal(encoded, &body); err != nil {
		return jsIntelRunRequest{}, fmt.Errorf("decode retry request: %w", err)
	}
	return body, nil
}

func (s *server) recoverJSIntelJobs() {
	if s.collectionPaused {
		return
	}
	if !s.dbReady {
		return
	}
	runs, err := core.ListRecoverableProjectJSRuns()
	if err != nil {
		log.Printf("[js-intel] list recoverable runs: %v", err)
		return
	}
	for _, run := range runs {
		if _, active := s.getJSIntelJob(run.ProjectID, run.ID); active {
			continue
		}
		body, decodeErr := retryJSIntelRequest(&http.Request{Body: http.NoBody}, run)
		if decodeErr != nil {
			s.failRecoveredJSIntelRun(run, "cannot restore crawl config: "+decodeErr.Error())
			continue
		}
		if jsIntelRequestHasCredentialPlaceholder(body.jscrawlReq) {
			s.failRecoveredJSIntelRun(run, "stored crawl config contains [redacted] credentials; retry manually with replacement credentials")
			continue
		}
		prepared, prepareErr := prepareJSIntelRun(body)
		if prepareErr != nil {
			s.failRecoveredJSIntelRun(run, "cannot restore crawl: "+prepareErr.Error())
			continue
		}
		prepared.resumeRunID = run.ID
		if run.Status == "running" {
			run.Status = "queued"
			run.Error = ""
			run.StartedAt = nil
			run.FinishedAt = nil
			queued, queueErr := core.SaveProjectJSRun(run)
			if queueErr != nil {
				s.failRecoveredJSIntelRun(run, "cannot queue recovered crawl: "+queueErr.Error())
				continue
			}
			run = queued
		}
		s.startJSIntelJob(run, prepared)
		log.Printf("[js-intel] queued recovery project=%d run=%d", run.ProjectID, run.ID)
	}
}

func appendJSResume(resume *jscrawl.ResumeCheckpoint, checkpoint *jscrawl.PageCheckpoint) {
	resume.Pages = append(resume.Pages, checkpoint.Page)
	resume.InlineScripts = append(resume.InlineScripts, checkpoint.InlineScripts...)
	resume.Forms = append(resume.Forms, checkpoint.Forms...)
	resume.SourceMaps = append(resume.SourceMaps, checkpoint.SourceMaps...)
	resume.SourceMapMatches = append(resume.SourceMapMatches, checkpoint.SourceMapMatches...)
	resume.Parameters = append(resume.Parameters, checkpoint.Parameters...)
	resume.WebSockets = append(resume.WebSockets, checkpoint.WebSockets...)
}

func decodeResumePage(stored core.ProjectJSPageCheckpoint, compact *jscrawl.ResumeCompactor) (*jscrawl.PageCheckpoint, error) {
	var checkpoint jscrawl.PageCheckpoint
	if err := json.Unmarshal(stored.Checkpoint, &checkpoint); err != nil {
		return nil, fmt.Errorf("decode checkpoint: %w", err)
	}
	if checkpoint.Page == nil || checkpoint.Page.URL == "" {
		return nil, fmt.Errorf("checkpoint has no page")
	}
	if checkpoint.Page.Err != "" || checkpoint.Page.Status == 0 {
		return nil, nil
	}
	compact.Compact(&checkpoint)
	return &checkpoint, nil
}

func loadJSIntelResume(projectID, runID int) (*jscrawl.ResumeCheckpoint, error) {
	return loadJSIntelResumeWithNavigation(projectID, runID, nil)
}

func loadJSIntelResumeWithNavigation(projectID, runID int, followDocuments *bool, transientOnly ...bool) (*jscrawl.ResumeCheckpoint, error) {
	resume := &jscrawl.ResumeCheckpoint{}
	compact := &jscrawl.ResumeCompactor{}
	resourceCompact := &jscrawl.ResourceResumeCompactor{}
	err := core.VisitProjectJSPageCheckpoints(projectID, runID, func(stored core.ProjectJSPageCheckpoint) error {
		if len(transientOnly) > 0 && transientOnly[0] {
			var retained jscrawl.PageCheckpoint
			if err := json.Unmarshal(stored.Checkpoint, &retained); err != nil {
				return err
			}
			if retained.Page != nil && retained.Page.Historical && retained.Page.Err != "" && reusableJSRetryPage(retained.Page, true) {
				appendJSResume(resume, &retained)
				return nil
			}
		}
		checkpoint, err := decodeResumePage(stored, compact)
		if err != nil {
			return err
		}
		if checkpoint != nil {
			if followDocuments != nil && !*followDocuments {
				resourceCompact.Compact(checkpoint)
			}
			appendJSResume(resume, checkpoint)
		}
		return nil
	})
	return resume, err
}

func reusableJSRetryPage(page *jscrawl.Page, transientOnly bool) bool {
	if page == nil {
		return false
	}
	if page.Err == "" && page.Status != 0 {
		return true
	}
	if transientOnly && page.Historical {
		kind := jscrawl.ArchiveErrorKind(page)
		return kind == "unavailable" || kind == "permission"
	}
	return false
}

func (s *server) failRecoveredJSIntelRun(run core.ProjectJSRun, reason string) {
	run.Status = "failed"
	run.Error = reason
	run.Result = ""
	finishedAt := time.Now().UTC()
	run.FinishedAt = &finishedAt
	if _, err := core.SaveProjectJSRun(run); err != nil {
		log.Printf("[js-intel] mark recovered run %d failed: %v", run.ID, err)
	}
}
