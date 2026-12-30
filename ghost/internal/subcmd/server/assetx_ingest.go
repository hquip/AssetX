package server

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/assetx"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
)

const assetXIngestTimeout = 4 * time.Minute

func assetXDeliveryTimeout(assetCount int) time.Duration {
	batchSize := 250
	if value, err := strconv.Atoi(os.Getenv("ASSETX_INGEST_BATCH")); err == nil && value > 0 && value <= 5000 {
		batchSize = value
	}
	// The old five seconds per batch budget expired while acknowledged
	// batches were still arriving. Allow each batch its request/retry budget.
	requestBudget := 2 * time.Minute
	if configured, err := time.ParseDuration(os.Getenv("ASSETX_HTTP_TIMEOUT")); err == nil && configured > requestBudget {
		requestBudget = configured
	}
	budget := assetXIngestTimeout + time.Duration((assetCount+batchSize-1)/batchSize)*(4*requestBudget+2*time.Second)
	if budget > 6*time.Hour {
		budget = 6 * time.Hour
	}
	return budget
}

// Parent run IDs distinguish the same local child ID in independent Ghosts.
func assetXJSRunExtID(run core.ProjectJSRun) string {
	parent := strings.TrimSpace(run.SourceRunID)
	if parent == "" {
		parent = strings.TrimSpace(os.Getenv("GHOST_NODE_ID"))
		if parent == "" {
			parent, _ = os.Hostname()
		}
	}
	return "ghost-js-" + parent + "-" + strconv.Itoa(run.ID)
}

type assetXIngestSummary struct {
	Enabled  bool   `json:"enabled"`
	Total    int    `json:"total"`
	Inserted int    `json:"inserted"`
	Updated  int    `json:"updated"`
	Skipped  int    `json:"skipped"`
	TaskID   int    `json:"task_id,omitempty"`
	Queued   bool   `json:"queued"`
	OutboxID int64  `json:"outbox_id,omitempty"`
	Error    string `json:"error,omitempty"`
}

type assetXSavedSessionPayload struct {
	SavedSessionID int               `json:"saved_session_id"`
	ObservedAt     time.Time         `json:"observed_at"`
	Expected       int               `json:"expected"`
	Offset         int               `json:"offset"`
	Result         hae.IngestResult  `json:"result"`
	Request        hae.IngestRequest `json:"request"`
}

func (s *server) ingestAssetX(request hae.IngestRequest, savedSessionIDs ...int) assetXIngestSummary {
	summary := assetXIngestSummary{Total: len(request.Assets)}
	if s.ruleRuntime == nil || s.ruleRuntime.platform == nil {
		return summary
	}
	summary.Enabled = s.ruleRuntime.platform.Enabled()
	if !summary.Enabled {
		return summary
	}
	ctx, cancel := context.WithTimeout(context.Background(), assetXDeliveryTimeout(len(request.Assets)))
	defer cancel()
	var offset int
	var acknowledged hae.IngestResult
	result, err := s.ruleRuntime.platform.IngestWithProgress(ctx, request, 0, hae.IngestResult{}, func(next int, result hae.IngestResult) error {
		offset, acknowledged = next, result
		return nil
	})
	if err != nil {
		summary.Error = s.safeAssetXError(err)
		var payload any = request
		if len(savedSessionIDs) > 0 && savedSessionIDs[0] > 0 && request.Task != nil {
			metadata := request
			metadata.Assets = nil
			observed := time.Time{}
			if session, err := core.GetSession(savedSessionIDs[0]); err == nil {
				var meta map[string]any
				if json.Unmarshal([]byte(session.Meta), &meta) == nil {
					if timestamp, ok := meta["finished_at"].(string); ok {
						observed, _ = time.Parse(time.RFC3339Nano, timestamp)
					}
				}
			}
			if observed.IsZero() && len(request.Assets) > 0 {
				observed, _ = time.Parse(time.RFC3339Nano, request.Assets[0].LastSeen)
			}
			payload = assetXSavedSessionPayload{SavedSessionID: savedSessionIDs[0], ObservedAt: observed,
				Expected: len(request.Assets), Offset: offset, Result: acknowledged, Request: metadata}
		}
		item, queueErr := s.enqueueAssetXOutbox(assetXOutboxKindIngest, payload)
		if queueErr == nil {
			summary.OutboxID = item.ID
			summary.Queued = assetXOutboxItemQueued(item)
		} else {
			log.Printf("[assetx] WARN persist ingest outbox: %s", s.safeAssetXError(queueErr))
		}
		log.Printf("[assetx] WARN asset ingest failed (%d assets, queued=%v): %s", len(request.Assets), summary.Queued, summary.Error)
		return summary
	}
	summary.Total = result.Total
	summary.Inserted = result.Inserted
	summary.Updated = result.Updated
	summary.Skipped = result.Skipped
	summary.TaskID = result.TaskID
	return summary
}

func assetXTask(extID, name, targets, status string, found int, raw map[string]any) *hae.IngestTask {
	progress := 100
	return &hae.IngestTask{
		ExtID: extID, Name: name, Targets: targets, Node: "ghost-server",
		Status: status, Progress: &progress, Found: &found, Raw: raw,
	}
}

func ghostAssetsForAssetX(assets []*models.Asset, observedAt time.Time) []hae.IngestAsset {
	return assetx.FromAssets(assets, observedAt)
}

func jsAssetsForAssetX(result *jscrawl.Result, observedAt time.Time) []hae.IngestAsset {
	return assetx.FromJSCrawl(result, observedAt)
}
