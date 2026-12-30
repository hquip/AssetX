package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

const haeReportTimeout = 30 * time.Second

func assetXRuleReportTimeout(matchCount int) time.Duration {
	batchSize := 500
	if configured, err := strconv.Atoi(os.Getenv("ASSETX_MATCH_BATCH")); err == nil && configured > 0 && configured <= 5000 {
		batchSize = configured
	}
	budget := haeReportTimeout + time.Duration((matchCount+batchSize-1)/batchSize)*(8*time.Minute+2*time.Second)
	if budget > 6*time.Hour {
		budget = 6 * time.Hour
	}
	return budget
}

type haeRuntime struct {
	engine   *hae.Engine
	platform *hae.PlatformClient
	syncMu   sync.Mutex
}

type haeReportSummary struct {
	Enabled  bool   `json:"enabled"`
	Matched  int    `json:"matched"`
	Reported int    `json:"reported"`
	Inserted int    `json:"inserted"`
	Updated  int    `json:"updated"`
	Skipped  int    `json:"skipped"`
	Queued   bool   `json:"queued"`
	OutboxID int64  `json:"outbox_id,omitempty"`
	Error    string `json:"error,omitempty"`
}

// newHaERuntime resolves the AssetX connection from the environment first and
// falls back to config.yaml's assetx section for anything left unset, so the
// push target can live alongside the other credentials in config.yaml instead
// of only in ASSETX_* environment variables.
func newHaERuntime(fallback config.AssetXConfig) (*haeRuntime, error) {
	engine := hae.New()
	cfg, err := hae.PlatformConfigFromEnv()
	if err != nil {
		return nil, err
	}
	if cfg.URL == "" {
		cfg.URL = strings.TrimRight(strings.TrimSpace(fallback.URL), "/")
	}
	if cfg.Token == "" {
		cfg.Token = strings.TrimSpace(fallback.Token)
	}
	if cfg.Source == "" {
		cfg.Source = strings.ToLower(strings.TrimSpace(fallback.Source))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	platform, err := hae.NewPlatformClient(engine, cfg)
	if err != nil {
		return nil, err
	}
	return &haeRuntime{engine: engine, platform: platform}, nil
}

func (s *server) registerHaERoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/hae/status", s.handleHaEStatus)
	mux.HandleFunc("/api/hae/sync", s.handleHaESync)
}

func (s *server) handleHaEStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.ruleRuntime == nil || s.ruleRuntime.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"enabled": false, "error": "HaE runtime unavailable"})
		return
	}
	platformStatus := hae.PlatformStatus{}
	if s.ruleRuntime.platform != nil {
		platformStatus = s.ruleRuntime.platform.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":   s.ruleRuntime.engine.Stats(),
		"platform": s.platformStatusResponse(platformStatus),
	})
}

func (s *server) handleHaESync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.ruleRuntime == nil || s.ruleRuntime.platform == nil || !s.ruleRuntime.platform.Enabled() {
		writeError(w, http.StatusServiceUnavailable, "AssetX integration is not configured")
		return
	}
	s.ruleRuntime.syncMu.Lock()
	err := s.ruleRuntime.platform.Sync(r.Context(), true)
	s.ruleRuntime.syncMu.Unlock()
	if err != nil {
		writeError(w, http.StatusBadGateway, s.safeAssetXError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":   s.ruleRuntime.engine.Stats(),
		"platform": s.platformStatusResponse(s.ruleRuntime.platform.Status()),
	})
}

func (s *server) platformStatusResponse(status hae.PlatformStatus) map[string]any {
	encoded, _ := json.Marshal(status)
	view := make(map[string]any)
	_ = json.Unmarshal(encoded, &view)
	if status.LastError != "" {
		view["last_error"] = s.safeAssetXError(errors.New(status.LastError))
	}
	for key, value := range map[string]time.Time{
		"last_sync": status.LastSync, "last_sync_attempt": status.LastSyncAttempt,
		"next_sync_attempt": status.NextSyncAttempt, "last_report": status.LastReport,
	} {
		if value.IsZero() {
			delete(view, key)
		}
	}
	return view
}

// prepareHaECrawl attaches the shared rule engine after attempting a due
// platform sync. Sync failures do not discard cached/bundled rules or stop the
// target crawl.
func (s *server) prepareHaECrawl(ctx context.Context, cfg *jscrawl.Config) {
	if cfg == nil || s.ruleRuntime == nil || s.ruleRuntime.engine == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.ruleRuntime.platform != nil && s.ruleRuntime.platform.Enabled() {
		s.ruleRuntime.syncMu.Lock()
		err := s.ruleRuntime.platform.SyncIfDue(ctx)
		s.ruleRuntime.syncMu.Unlock()
		if err != nil {
			log.Printf("[hae] WARN AssetX rule sync failed; using current rules: %s", s.safeAssetXError(err))
		}
	}
	cfg.HaE = s.ruleRuntime.engine
}

func (s *server) reportHaECrawl(result *jscrawl.Result, metadata map[string]any) haeReportSummary {
	summary := haeReportSummary{}
	if result == nil {
		return summary
	}
	if s.ruleRuntime != nil && s.ruleRuntime.platform != nil {
		summary.Enabled = s.ruleRuntime.platform.Enabled()
	}
	for _, page := range result.Pages {
		if page != nil {
			summary.Matched += len(page.HaEMatches)
		}
	}
	if !summary.Enabled || summary.Matched == 0 {
		return summary
	}

	ctx, cancel := context.WithTimeout(context.Background(), assetXRuleReportTimeout(summary.Matched))
	defer cancel()
	observedAt := time.Now().UTC()
	reports := make([]hae.ReportMatch, 0, summary.Matched)
	for _, page := range result.Pages {
		if page == nil || len(page.HaEMatches) == 0 {
			continue
		}
		reports = append(reports, reportMatchesForPage(page, observedAt, metadata)...)
	}
	if len(reports) == 0 {
		return summary
	}
	batch, err := s.ruleRuntime.platform.Report(ctx, reports)
	if err != nil {
		summary.Error = s.safeAssetXError(err)
		item, queueErr := s.enqueueAssetXOutbox(assetXOutboxKindRuleMatches, assetXRuleMatchesPayload{Matches: reports})
		if queueErr == nil {
			summary.OutboxID = item.ID
			summary.Queued = assetXOutboxItemQueued(item)
		} else {
			log.Printf("[hae] WARN persist rule-match outbox: %s", s.safeAssetXError(queueErr))
		}
		log.Printf("[hae] WARN AssetX match report failed for %d matches (queued=%v): %s", summary.Matched, summary.Queued, summary.Error)
		return summary
	}
	summary.Reported = len(reports)
	summary.Inserted = batch.Inserted
	summary.Updated = batch.Updated
	summary.Skipped = batch.Skipped
	return summary
}

func reportMatchesForPage(page *jscrawl.Page, observedAt time.Time, metadata map[string]any) []hae.ReportMatch {
	if page == nil || len(page.HaEMatches) == 0 {
		return nil
	}
	host := ""
	if parsed, err := url.Parse(page.URL); err == nil {
		host = strings.ToLower(parsed.Hostname())
	}
	contextValues := map[string]any{
		"page_source":  page.Source,
		"depth":        page.Depth,
		"status":       page.Status,
		"content_type": page.ContentType,
		"body_length":  page.BodyLen,
	}
	if page.Historical {
		contextValues["historical"] = true
		contextValues["snapshot_url"] = page.SnapshotURL
		contextValues["archived_at"] = page.ArchivedAt
		contextValues["archive_digest"] = page.ArchiveDigest
		contextValues["current_state"] = "unverified"
		if archived, err := time.Parse(time.RFC3339, page.ArchivedAt); err == nil {
			observedAt = archived.UTC()
		}
	}
	metadataValues := make(map[string]any, len(metadata)+1)
	for key, value := range metadata {
		metadataValues[key] = value
	}
	metadataValues["collector"] = "ghost-jscrawl"
	reports := make([]hae.ReportMatch, 0, len(page.HaEMatches))
	for _, match := range page.HaEMatches {
		matchMetadata := metadataValues
		if match.CredentialKind != "" {
			matchMetadata = make(map[string]any, len(metadataValues)+3)
			for key, value := range metadataValues {
				matchMetadata[key] = value
			}
			matchMetadata["credential_value_matched"] = true
			matchMetadata["credential_kind"] = match.CredentialKind
			matchMetadata["credential_validation"] = "literal_only"
		}
		reports = append(reports, hae.ReportMatch{
			RuleKey: postgresReportText(match.RuleKey), Group: postgresReportText(match.Group), Name: postgresReportText(match.Name),
			Host: host, URL: postgresReportText(page.URL), Scope: postgresReportText(match.Scope),
			MatchedValue: core.LimitJSFindingValue(postgresReportText(match.RawValue())), Context: contextValues,
			ObservedAt: observedAt, Metadata: matchMetadata,
		})
	}
	return reports
}

// PostgreSQL text cannot contain NUL. Preserve that byte as a visible escape
// rather than letting one binary match reject an entire rule-report batch.
func postgresReportText(value string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(value, "\uFFFD"), "\x00", `\x00`)
}
