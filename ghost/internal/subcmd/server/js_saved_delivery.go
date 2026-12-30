package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

type savedJSDelivery struct {
	ProjectID       int               `json:"project_id"`
	RunID           int               `json:"saved_js_run_id"`
	Checksum        string            `json:"result_checksum"`
	Expected        int               `json:"expected_assets"`
	Offset          int               `json:"offset"`
	Result          hae.IngestResult  `json:"result"`
	Request         hae.IngestRequest `json:"request"`
	ObservedAt      time.Time         `json:"observed_at"`
	AssetsDelivered bool              `json:"assets_delivered"`
	RulePage        int               `json:"rule_page"`
	RuleMatch       int               `json:"rule_match"`
}

const savedJSRuleBatchLimit = 500

type savedJSAssetProjection struct {
	Pages         []*jscrawl.Page           `json:"pages"`
	JavaScript    []*jscrawl.JavaScriptFile `json:"javascript"`
	InlineScripts []*jscrawl.InlineScript   `json:"inline_scripts"`
	Routes        []*jscrawl.Route          `json:"routes"`
	SourceMaps    []*jscrawl.SourceMapInfo  `json:"source_maps"`
}

func loadSavedJSForDelivery(projectID, runID int) (*jscrawl.Result, string, error) {
	var projected savedJSAssetProjection
	checksum, err := core.DecodeProjectJSRunPayload(projectID, runID, &projected)
	if err != nil {
		return nil, "", err
	}
	return &jscrawl.Result{Pages: projected.Pages, JavaScript: projected.JavaScript, InlineScripts: projected.InlineScripts, Routes: projected.Routes, SourceMaps: projected.SourceMaps}, checksum, nil
}

// Assets already own their converted metadata. Only the page fields used by
// reportMatchesForPage need to stay live while acknowledged batches are sent.
func compactSavedJSForReports(result *jscrawl.Result) {
	for _, page := range result.Pages {
		if page != nil {
			*page = jscrawl.Page{URL: page.URL, Source: page.Source, Depth: page.Depth, Status: page.Status, ContentType: page.ContentType, BodyLen: page.BodyLen, HaEMatches: page.HaEMatches, Historical: page.Historical, SnapshotURL: page.SnapshotURL, ArchivedAt: page.ArchivedAt, ArchiveDigest: page.ArchiveDigest}
		}
	}
	*result = jscrawl.Result{Pages: result.Pages}
}

func (s *server) queueSavedJSDelivery(run core.ProjectJSRun, payload []byte, request hae.IngestRequest, observed time.Time) assetXIngestSummary {
	return s.queueSavedJSDeliveryChecksum(run, fmt.Sprintf("%x", sha256.Sum256(payload)), request, observed)
}

func (s *server) queueSavedJSDeliveryChecksum(run core.ProjectJSRun, checksum string, request hae.IngestRequest, observed time.Time) assetXIngestSummary {
	summary := assetXIngestSummary{Enabled: s.assetXPlatformEnabled(), Total: len(request.Assets)}
	if !summary.Enabled {
		return summary
	}
	ref := savedJSDelivery{ProjectID: run.ProjectID, RunID: run.ID, Checksum: checksum, Expected: len(request.Assets), ObservedAt: observed, Request: request}
	ref.Request.Assets = nil
	item, err := s.enqueueAssetXOutbox(assetXOutboxKindIngest, ref)
	if err != nil {
		summary.Error = s.safeAssetXError(err)
		return summary
	}
	summary.OutboxID = item.ID
	summary.Queued = assetXOutboxItemQueued(item)
	return summary
}

func (s *server) deliverSavedJS(ctx context.Context, item core.AssetXOutboxItem, saved savedJSDelivery) error {
	result, checksum, err := loadSavedJSForDelivery(saved.ProjectID, saved.RunID)
	if err != nil {
		return err
	}
	if checksum != saved.Checksum {
		return fmt.Errorf("saved JavaScript result changed; queue a new delivery")
	}
	if hasHistoricalJSPages(result) {
		return fmt.Errorf("historical JavaScript requires archive replay; queue via push-history")
	}
	assets := jsAssetsForAssetX(result, saved.ObservedAt)
	compactSavedJSForReports(result)
	if len(assets) != saved.Expected {
		return fmt.Errorf("saved JavaScript asset count changed")
	}
	persist := func() error {
		plain, err := s.marshalAssetXOutboxPayload(saved)
		if err != nil {
			return err
		}
		sealed, err := s.ruleRuntime.platform.SealOutboxPayload(item.Kind, plain)
		if err != nil {
			return err
		}
		return core.UpdateAssetXOutboxPayload(item.ID, sealed)
	}
	if !saved.AssetsDelivered {
		request := saved.Request
		request.Assets = assets
		deliveryCtx, cancel := context.WithTimeout(ctx, assetXDeliveryTimeout(saved.Expected-saved.Offset))
		_, err = s.ruleRuntime.platform.IngestWithProgress(deliveryCtx, request, saved.Offset, saved.Result, func(offset int, ack hae.IngestResult) error {
			saved.Offset = offset
			saved.Result = ack
			return persist()
		})
		cancel()
		if err != nil {
			return err
		}
		if saved.Result.Rejected != 0 || saved.Result.Inserted+saved.Result.Updated+saved.Result.Skipped != saved.Expected {
			return fmt.Errorf("X did not accept all saved JavaScript assets")
		}
		saved.AssetsDelivered = true
		if err = persist(); err != nil {
			return err
		}
	}
	metadata := map[string]any{}
	if saved.Request.Task != nil {
		metadata, _ = saved.Request.Task.Raw.(map[string]any)
	}
	for saved.RulePage < len(result.Pages) {
		nextPage, nextMatch := saved.RulePage, saved.RuleMatch
		var reports []hae.ReportMatch
		for nextPage < len(result.Pages) && len(reports) < savedJSRuleBatchLimit {
			page := result.Pages[nextPage]
			if page == nil || nextMatch >= len(page.HaEMatches) {
				nextPage++
				nextMatch = 0
				continue
			}
			end := nextMatch + savedJSRuleBatchLimit - len(reports)
			if end > len(page.HaEMatches) {
				end = len(page.HaEMatches)
			}
			copyPage := *page
			copyPage.HaEMatches = page.HaEMatches[nextMatch:end]
			reports = append(reports, reportMatchesForPage(&copyPage, saved.ObservedAt, metadata)...)
			nextMatch = end
			if nextMatch == len(page.HaEMatches) {
				nextPage++
				nextMatch = 0
			}
		}
		if len(reports) == 0 {
			saved.RulePage = nextPage
			saved.RuleMatch = nextMatch
			return persist()
		}
		reportCtx, cancel := context.WithTimeout(ctx, assetXRuleReportTimeout(len(reports)))
		_, err = s.ruleRuntime.platform.Report(reportCtx, reports)
		cancel()
		if err != nil {
			return err
		}
		saved.RulePage, saved.RuleMatch = nextPage, nextMatch
		if err = persist(); err != nil {
			return err
		}
	}
	return nil
}

// Replays an already saved result; this endpoint never visits target sites.
func (s *server) handleSavedJSPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	projectID, runID, err := parseJSIntelRunIDs(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	run, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if run.Status == "running" || run.Status == "queued" {
		writeError(w, 409, "finish saving the result before replaying it")
		return
	}
	result, checksum, err := loadSavedJSForDelivery(projectID, runID)
	if err != nil {
		writeError(w, 409, "no saved JavaScript result")
		return
	}
	if hasHistoricalJSPages(result) {
		s.handleHistoricalJSPush(w, r)
		return
	}
	project, err := core.GetProject(projectID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	observed := run.UpdatedAt
	if run.FinishedAt != nil {
		observed = *run.FinishedAt
	}
	status := "done"
	if run.Status != "done" {
		status = "failed"
	}
	metadata := map[string]any{"ghost_project_id": projectID, "ghost_js_run_id": runID, "ghost_source_run_id": run.SourceRunID, "entrypoint": "js-intel", "execution_status": run.Status, "replayed_from_saved_result": true}
	request := hae.IngestRequest{Vendor: project.Name, Task: assetXTask(assetXJSRunExtID(run), run.Name, run.Seeds, status, len(result.Pages), metadata), Assets: jsAssetsForAssetX(result, observed)}
	compactSavedJSForReports(result)
	summary := s.queueSavedJSDeliveryChecksum(run, checksum, request, observed)
	if summary.Error != "" {
		writeError(w, 500, summary.Error)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"run_id": runID, "collection_started": false, "assetx_ingest": summary})
}

func hasHistoricalJSPages(result *jscrawl.Result) bool {
	if result != nil {
		for _, page := range result.Pages {
			if page != nil && page.Historical {
				return true
			}
		}
	}
	return false
}

// Finalizes complete checkpoints after a failed final save. Administrative
// pause and a full progress count prevent concurrent/incomplete live crawls
// from being mislabeled as complete. Original checkpoints remain untouched.
func (s *server) handleFinalizeSavedJS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	if !s.collectionPaused {
		writeError(w, 409, "pause collection before finalizing saved checkpoints")
		return
	}
	projectID, runID, err := parseJSIntelRunIDs(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	run, err := core.GetProjectJSRunMeta(projectID, runID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if run.ProgressTotal <= 0 || run.ProgressCompleted < run.ProgressTotal {
		writeError(w, 409, "crawl progress is incomplete")
		return
	}
	if _, active := s.getJSIntelJob(projectID, runID); active {
		writeError(w, 409, "run already has an active worker")
		return
	}
	run.Status = "running"
	run.Error = ""
	run.FinishedAt = nil
	run.CurrentURL = "正在整理已保存检查点"
	if run, err = core.SaveProjectJSRun(run); err != nil {
		writeProjectStorageError(w, err)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &jsIntelJob{projectID: projectID, runID: runID, cancel: cancel}
	s.putJSIntelJob(job)
	go func() {
		defer s.removeJSIntelJob(job)
		defer cancel()
		fail := func(err error) { s.markJSIntelJobFailed(projectID, runID, "finalize saved checkpoints: "+err.Error()) }
		body, err := retryJSIntelRequest(&http.Request{Body: http.NoBody}, run)
		if err != nil {
			fail(err)
			return
		}
		result, payload, err := loadJSFinalizationResult(run, body.FollowDocumentLinks)
		if err != nil {
			fail(err)
			return
		}
		log.Printf("[js-finalize] run=%d payload=%d bytes; preparing structured indexes", runID, len(payload))
		if ctx.Err() != nil {
			fail(ctx.Err())
			return
		}
		// Preserve checkpoints even when an older run did not store the flag.
		body.FollowDocumentLinks = new(bool)
		config, _ := json.Marshal(redactedJSCrawlRequest(body.jscrawlReq))
		run.Config = string(config)
		if _, err = core.SaveProjectJSRun(run); err != nil {
			fail(err)
			return
		}
		status, reason := "done", ""
		for _, page := range result.Pages {
			if page != nil && page.Historical {
				status, reason, _ = historicalJSOutcome(result.Pages, status, reason)
				break
			}
		}
		_, err = core.CompleteProjectJSRun(projectID, runID, status, reason, payload, structuredJSResult(result))
		if err != nil {
			fail(err)
			return
		}
		log.Printf("[js-finalize] run=%d completed from saved observations", runID)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"run_id": runID, "finalizing_saved_checkpoints": true, "collection_started": false})
}

func loadJSFinalizationResult(run core.ProjectJSRun, followDocuments *bool) (*jscrawl.Result, json.RawMessage, error) {
	payload, err := core.LoadProjectJSRunPayload(run.ProjectID, run.ID)
	if err == nil {
		var result jscrawl.Result
		if err := json.Unmarshal(payload, &result); err != nil {
			return nil, nil, err
		}
		if len(result.Pages) < run.ProgressCompleted {
			return nil, nil, fmt.Errorf("saved result page count is incomplete")
		}
		return &result, payload, nil
	}
	if !errors.Is(err, core.ErrProjectJSRunPayloadNotFound) {
		return nil, nil, err
	}
	resume, err := loadSavedJSObservations(run.ProjectID, run.ID, followDocuments)
	if err != nil {
		return nil, nil, err
	}
	if len(resume.Pages) < run.ProgressCompleted {
		return nil, nil, fmt.Errorf("saved checkpoint count is incomplete")
	}
	result := &jscrawl.Result{Pages: resume.Pages, InlineScripts: resume.InlineScripts, Forms: resume.Forms, SourceMaps: resume.SourceMaps, Parameters: resume.Parameters, WebSockets: resume.WebSockets, KnownFiles: resume.KnownFiles}
	_ = json.Unmarshal([]byte(run.Seeds), &result.Seeds)
	jscrawl.FinalizeResult(result)
	result.Secrets = append(result.Secrets, resume.SourceMapMatches...)
	payload, err = json.Marshal(result)
	return result, payload, err
}

// Finalization retains failed HTTP observations as well as successful pages.
// Crawl recovery intentionally skips failures so they can be retried; using
// that filter for a completed saved crawl would lose original observations.
func loadSavedJSObservations(projectID, runID int, followDocuments *bool) (*jscrawl.ResumeCheckpoint, error) {
	resume := &jscrawl.ResumeCheckpoint{}
	compact := &jscrawl.ResumeCompactor{}
	resources := &jscrawl.ResourceResumeCompactor{}
	err := core.VisitProjectJSPageCheckpoints(projectID, runID, func(stored core.ProjectJSPageCheckpoint) error {
		var cp jscrawl.PageCheckpoint
		if err := json.Unmarshal(stored.Checkpoint, &cp); err != nil {
			return err
		}
		if cp.Page == nil || cp.Page.URL == "" {
			return fmt.Errorf("saved observation has no URL")
		}
		compact.Compact(&cp)
		if followDocuments != nil && !*followDocuments {
			resources.Compact(&cp)
		}
		appendJSResume(resume, &cp)
		return nil
	})
	return resume, err
}
