package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/assetx"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

func historicalJSAssetsForAssetX(result *jscrawl.Result, prepared preparedJSIntelRun, observedAt time.Time) []hae.IngestAsset {
	roots := prepared.cfg.DiscoveryRoots
	if len(roots) == 0 {
		for _, seed := range prepared.seeds {
			if parsed, err := url.Parse(seed); err == nil && parsed.Hostname() != "" {
				roots = append(roots, parsed.Hostname())
			}
		}
	}
	var exclusions []*regexp.Regexp
	for _, pattern := range prepared.cfg.ExcludePatterns {
		if compiled, err := regexp.Compile(pattern); err == nil {
			exclusions = append(exclusions, compiled)
		}
	}
	return assetx.FromHistoricalJSCrawl(result, observedAt, func(address string) bool {
		for _, pattern := range exclusions {
			if pattern.MatchString(address) {
				return false
			}
		}
		parsed, err := url.Parse(address)
		return err == nil && parsed.User == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") &&
			hostWithinAutoJSScope(strings.ToLower(parsed.Hostname()), roots)
	})
}

func (s *server) handleHistoricalJSPush(w http.ResponseWriter, r *http.Request) {
	if !s.projectDBAvailable(w) {
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	projectID, runID, err := parseJSIntelRunIDs(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	run, err := core.GetProjectJSRun(projectID, runID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if run.Status == "running" || run.Status == "queued" {
		writeError(w, 409, "historical task is still active")
		return
	}
	if !s.assetXPlatformEnabled() {
		writeError(w, 503, "X integration is not configured")
		return
	}
	result, checksum, err := loadHistoricalSavedResult(run)
	if err != nil {
		writeError(w, 400, "saved historical result is unavailable")
		return
	}
	historical := false
	for _, page := range result.Pages {
		historical = historical || page != nil && page.Historical
	}
	if !historical {
		writeError(w, 400, "run contains no historical JS observations")
		return
	}
	body, err := retryJSIntelRequest(&http.Request{Body: http.NoBody}, run)
	if err != nil {
		writeError(w, 400, "stored historical configuration is unavailable")
		return
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	_, policy, err := loadProjectAutoJSPolicy(projectID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	prepared.cfg.DiscoveryRoots = policy.roots
	prepared.cfg.ExcludePatterns = append(prepared.cfg.ExcludePatterns, policy.patterns...)
	observedAt := run.UpdatedAt
	if run.FinishedAt != nil {
		observedAt = *run.FinishedAt
	}
	assets := historicalJSAssetsForAssetX(result, prepared, observedAt)
	item, err := s.enqueueAssetXOutbox(assetXOutboxKindIngest, historicalJSReplayReference{ProjectID: projectID, HistoricalJSRunID: runID,
		ResultChecksum: checksum, ScopeFingerprint: historicalScopeFingerprint(prepared), ExpectedAssets: len(assets)})
	if err != nil {
		writeError(w, 500, s.safeAssetXError(err))
		return
	}
	code := http.StatusAccepted
	if item.Status == "delivered" {
		code = http.StatusOK
	}
	writeJSON(w, code, map[string]any{"project_id": projectID, "run_id": runID, "assets": len(assets),
		"assetx_ingest": assetXIngestSummary{Enabled: true, Queued: assetXOutboxItemQueued(item), OutboxID: item.ID}, "delivery_status": item.Status, "collection_started": false})
}

func historicalRuleReportResult(result *jscrawl.Result, assets []hae.IngestAsset, persisted bool) *jscrawl.Result {
	allowed := map[string]bool{}
	for _, asset := range assets {
		if extra, ok := asset.Extra.(map[string]any); ok {
			if history, ok := extra["history"].(map[string]any); ok {
				if origin, ok := history["origin_url"].(string); ok {
					allowed[origin] = true
				}
			}
		}
	}
	filtered := &jscrawl.Result{}
	for _, page := range result.Pages {
		if page != nil && page.Historical && page.Err == "" && allowed[page.URL] {
			copyPage := *page
			copyPage.HaEMatches = nil
			for _, match := range page.HaEMatches {
				if !persisted || !match.Protected {
					copyPage.HaEMatches = append(copyPage.HaEMatches, match)
				}
			}
			filtered.Pages = append(filtered.Pages, &copyPage)
		}
	}
	return filtered
}
