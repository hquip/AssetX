package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

// Reference the durable result instead of duplicating a potentially large
// archive payload. Cursors are committed after each acknowledged batch.
type historicalJSReplayReference struct {
	ProjectID         int              `json:"project_id"`
	HistoricalJSRunID int              `json:"historical_js_run_id"`
	ResultChecksum    string           `json:"result_checksum"`
	ScopeFingerprint  string           `json:"scope_fingerprint"`
	ExpectedAssets    int              `json:"expected_assets"`
	Offset            int              `json:"offset"`
	Result            hae.IngestResult `json:"result"`
	AssetsDelivered   bool             `json:"assets_delivered"`
	RuleOffset        int              `json:"rule_offset"`
}

func historicalResultChecksum(value string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}
func historicalScopeFingerprint(prepared preparedJSIntelRun) string {
	roots := append([]string(nil), prepared.cfg.DiscoveryRoots...)
	excludes := append([]string(nil), prepared.cfg.ExcludePatterns...)
	sort.Strings(roots)
	sort.Strings(excludes)
	encoded, _ := json.Marshal([][]string{roots, excludes})
	return historicalResultChecksum(string(encoded))
}

func (s *server) deliverHistoricalJSReplay(ctx context.Context, item core.AssetXOutboxItem, saved historicalJSReplayReference) error {
	run, err := core.GetProjectJSRun(saved.ProjectID, saved.HistoricalJSRunID)
	if err != nil {
		return err
	}
	result, checksum, err := loadHistoricalSavedResult(run)
	if err != nil {
		return err
	}
	if checksum != saved.ResultChecksum {
		return fmt.Errorf("saved historical result changed; queue a new replay")
	}
	body, err := retryJSIntelRequest(&http.Request{Body: http.NoBody}, run)
	if err != nil {
		return err
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		return err
	}
	_, policy, err := loadProjectAutoJSPolicy(saved.ProjectID)
	if err != nil {
		return err
	}
	prepared.cfg.DiscoveryRoots = policy.roots
	prepared.cfg.ExcludePatterns = append(prepared.cfg.ExcludePatterns, policy.patterns...)
	if historicalScopeFingerprint(prepared) != saved.ScopeFingerprint {
		return fmt.Errorf("historical project scope changed; queue a new replay")
	}
	observed := run.UpdatedAt
	if run.FinishedAt != nil {
		observed = *run.FinishedAt
	}
	assets := historicalJSAssetsForAssetX(result, prepared, observed)
	if len(assets) != saved.ExpectedAssets {
		return fmt.Errorf("saved historical asset count changed")
	}
	metadata := map[string]any{"ghost_project_id": run.ProjectID, "ghost_js_run_id": run.ID, "ghost_source_run_id": run.SourceRunID,
		"entrypoint": "js-intel", "historical": true, "analysis_mode": "archive", "replayed_from_saved_result": true, "archive_snapshot_count": len(result.Pages), "execution_status": run.Status, "partial_results": run.Status != "done"}
	status := "done"
	if run.Status != "done" {
		status = "failed"
	}
	persist := func() error {
		plaintext, err := s.marshalAssetXOutboxPayload(saved)
		if err != nil {
			return err
		}
		sealed, err := s.ruleRuntime.platform.SealOutboxPayload(item.Kind, plaintext)
		if err != nil {
			return err
		}
		return core.UpdateAssetXOutboxPayload(item.ID, sealed)
	}
	if !saved.AssetsDelivered {
		deliveryCtx, cancel := context.WithTimeout(ctx, assetXDeliveryTimeout(saved.ExpectedAssets-saved.Offset))
		_, err = s.ruleRuntime.platform.IngestWithProgress(deliveryCtx, hae.IngestRequest{Vendor: prepared.project.Name,
			Task: assetXTask(assetXJSRunExtID(run), run.Name, strings.Join(prepared.seeds, ","), status, len(assets), metadata), Assets: assets}, saved.Offset, saved.Result,
			func(offset int, ack hae.IngestResult) error {
				saved.Offset = offset
				saved.Result = ack
				return persist()
			})
		cancel()
		if err != nil {
			return err
		}
		if saved.Result.Rejected > 0 || saved.Result.Inserted+saved.Result.Updated+saved.Result.Skipped != len(assets) {
			return fmt.Errorf("X did not accept all historical assets")
		}
		saved.AssetsDelivered = true
		if err := persist(); err != nil {
			return err
		}
	}
	filtered := historicalRuleReportResult(result, assets, true)
	var reports []hae.ReportMatch
	for _, page := range filtered.Pages {
		reports = append(reports, reportMatchesForPage(page, observed, metadata)...)
	}
	for saved.RuleOffset < len(reports) {
		end := saved.RuleOffset + 100
		if end > len(reports) {
			end = len(reports)
		}
		reportCtx, cancel := context.WithTimeout(ctx, assetXRuleReportTimeout(end-saved.RuleOffset))
		_, err := s.ruleRuntime.platform.Report(reportCtx, reports[saved.RuleOffset:end])
		cancel()
		if err != nil {
			return err
		}
		saved.RuleOffset = end
		if err := persist(); err != nil {
			return err
		}
	}
	return nil
}
