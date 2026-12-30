package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

func (s *server) stageJSCheckpointBatch(run core.ProjectJSRun, prepared preparedJSIntelRun) (bool, error) {
	batch, err := core.NextJSCheckpointDeliveryBatch(run.ProjectID, run.ID)
	if err != nil || len(batch.Pages) == 0 {
		return false, err
	}
	result := &jscrawl.Result{}
	var observed time.Time
	resourceCompact := &jscrawl.ResourceResumeCompactor{}
	for _, stored := range batch.Pages {
		var cp jscrawl.PageCheckpoint
		if err = json.Unmarshal(stored.Checkpoint, &cp); err != nil {
			return false, err
		}
		if cp.Page == nil {
			return false, fmt.Errorf("checkpoint has no page")
		}
		if prepared.cfg.FollowDocumentLinks != nil && !*prepared.cfg.FollowDocumentLinks {
			resourceCompact.Compact(&cp)
		}
		result.Pages = append(result.Pages, cp.Page)
		result.InlineScripts = append(result.InlineScripts, cp.InlineScripts...)
		result.Forms = append(result.Forms, cp.Forms...)
		result.SourceMaps = append(result.SourceMaps, cp.SourceMaps...)
		result.Parameters = append(result.Parameters, cp.Parameters...)
		if stored.CreatedAt.After(observed) {
			observed = stored.CreatedAt
		}
	}
	jscrawl.FinalizeResult(result)
	assets := jsAssetsForAssetX(result, observed)
	if len(prepared.body.HistoricalSnapshots) > 0 {
		assets = historicalJSAssetsForAssetX(result, prepared, observed)
	}
	// No task snapshot: delayed partial delivery must never downgrade a final
	// completion receipt. The normal final report still links all assets.
	plaintext, err := s.marshalAssetXOutboxPayload(hae.IngestRequest{Vendor: prepared.project.Name, Assets: assets})
	if err != nil {
		return false, err
	}
	sealed, err := s.ruleRuntime.platform.SealOutboxPayload(assetXOutboxKindIngest, plaintext)
	if err != nil {
		return false, err
	}
	hash := sha256.Sum256([]byte(fmt.Sprintf("js-checkpoints:%d:%d:%d:%d", run.ProjectID, run.ID, batch.After, batch.Through)))
	_, err = core.QueueJSCheckpointDelivery(run.ProjectID, run.ID, batch, sealed, fmt.Sprintf("%x", hash))
	if err != nil {
		return false, err
	}
	s.signalAssetXOutboxWorker()
	return true, nil
}

// The producer only handles bounded batches of durable checkpoints. Network
// retries run in the existing outbox worker, independently of the crawler.
func (s *server) startJSCheckpointDelivery(run core.ProjectJSRun, prepared preparedJSIntelRun) func() {
	if !s.dbReady || !s.assetXPlatformEnabled() || len(prepared.body.HistoricalSnapshots) > 0 {
		return func() {}
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		flush := func(all bool) {
			for i := 0; all || i < 4; i++ {
				more, err := s.stageJSCheckpointBatch(run, prepared)
				if err != nil {
					log.Printf("[js-intel] checkpoint delivery run=%d: %s", run.ID, s.safeAssetXError(err))
					return
				}
				if !more {
					return
				}
			}
		}
		s.publishJSRunningTask(run, prepared)
		lastHeartbeat := time.Now()
		flush(false)
		for {
			select {
			case <-ticker.C:
				flush(false)
				if time.Since(lastHeartbeat) >= time.Minute {
					s.publishJSRunningTask(run, prepared)
					lastHeartbeat = time.Now()
				}
			case <-stop:
				flush(true)
				return
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stop); <-done }) }
}

func (s *server) publishJSRunningTask(run core.ProjectJSRun, prepared preparedJSIntelRun) {
	meta, err := core.GetProjectJSRunMeta(run.ProjectID, run.ID)
	if err != nil || meta.Status != "running" {
		return
	}
	raw := map[string]any{"entrypoint": "js-intel", "execution_status": "running", "ghost_project_id": run.ProjectID, "ghost_js_run_id": run.ID, "ghost_source_run_id": run.SourceRunID, "partial_results": true}
	task := assetXTask(assetXJSRunExtID(run), run.Name, strings.Join(prepared.seeds, ","), "running", meta.ProgressCompleted, raw)
	percent := 0
	if meta.ProgressTotal > 0 {
		percent = meta.ProgressCompleted * 100 / meta.ProgressTotal
		if percent > 99 {
			percent = 99
		}
	}
	task.Progress = &percent
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Best-effort heartbeats are never queued: an old heartbeat must not arrive
	// after the durable terminal receipt and regress a completed task.
	if _, err = s.ruleRuntime.platform.Ingest(ctx, hae.IngestRequest{Vendor: prepared.project.Name, Task: task}); err != nil {
		log.Printf("[js-intel] live task run=%d: %s", run.ID, s.safeAssetXError(err))
	}
}

// Explicitly export saved work without resuming target collection. This is
// also available while administratively paused; the outbox remains durable.
func (s *server) handleJSCheckpointPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	if !s.dbReady || !s.assetXPlatformEnabled() {
		writeError(w, 503, "X integration unavailable")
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
	body, err := retryJSIntelRequest(&http.Request{Body: http.NoBody}, run)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	go func() {
		for {
			more, err := s.stageJSCheckpointBatch(run, prepared)
			if err != nil {
				log.Printf("[js-intel] saved checkpoint export run=%d: %s", runID, s.safeAssetXError(err))
				return
			}
			if !more {
				return
			}
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"project_id": projectID, "run_id": runID, "queued": true, "collection_started": false})
}
