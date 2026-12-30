package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

const reconWatchHistoryPageSize = 100

type reconWatchSettings struct {
	FingerprintPivot bool     `json:"fingerprint_pivot"`
	ReconLoop        bool     `json:"recon_loop"`
	AutoJS           bool     `json:"auto_js"`
	DynamicJS        bool     `json:"dynamic_js"`
	DNSBrute         bool     `json:"dns_brute"`
	Sources          []string `json:"sources,omitempty"`
}

func (s *server) handleReconWatch(w http.ResponseWriter, r *http.Request, projectID int) {
	switch r.Method {
	case http.MethodGet:
		item, err := core.GetReconWatch(projectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		writeJSON(w, 200, item)
	case http.MethodPut:
		var body struct {
			Enabled  bool               `json:"enabled"`
			Interval int                `json:"interval_minutes"`
			Settings reconWatchSettings `json:"settings"`
		}
		if err := decodeProjectJSON(w, r, &body); err != nil {
			writeError(w, 400, "invalid watch configuration")
			return
		}
		_, policy, err := loadProjectAutoJSPolicy(projectID)
		if err != nil {
			writeProjectStorageError(w, err)
			return
		}
		if body.Enabled && len(policy.roots) == 0 {
			writeError(w, 400, "revisit requires project root-domain scopes")
			return
		}
		settings, _ := json.Marshal(body.Settings)
		item, err := core.SaveReconWatch(core.ReconWatch{ProjectID: projectID, Enabled: body.Enabled, IntervalMinutes: body.Interval, Settings: settings})
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, item)
	default:
		writeError(w, 405, "method not allowed")
	}
}

func assetSnapshotKey(asset *models.Asset) string {
	if asset == nil {
		return ""
	}
	if asset.URL != "" {
		return "url:" + asset.URL
	}
	return asset.Key()
}

func (s *server) handleAssetTimeline(w http.ResponseWriter, r *http.Request, projectID int) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	snapshots := make([]core.Session, 0)
	var changes []map[string]any
	var current core.Session
	var newByKey map[string]*models.Asset
	err := core.WalkProjectSessionHistory(r.Context(), projectID, reconWatchHistoryPageSize, func(previous core.Session, assets []*models.Asset) error {
		snapshots = append(snapshots, previous)
		oldByKey := map[string]*models.Asset{}
		for _, asset := range assets {
			oldByKey[assetSnapshotKey(asset)] = asset
		}
		if newByKey == nil {
			current, newByKey = previous, oldByKey
			return nil
		}
		for _, key := range sortedSnapshotKeys(newByKey) {
			asset := newByKey[key]
			kind := ""
			prior := oldByKey[key]
			if prior == nil {
				kind = "new_observation"
			} else if prior.IP != asset.IP {
				kind = "address_changed"
			} else if prior.FaviconHash != asset.FaviconHash || prior.Server != asset.Server || strings.Join(prior.Products, ",") != strings.Join(asset.Products, ",") {
				kind = "fingerprint_changed"
			}
			if kind != "" {
				changes = append(changes, map[string]any{"kind": kind, "key": key, "url": asset.URL, "host": asset.Host, "ip": asset.IP, "observed_at": current.CreatedAt, "session_id": current.ID, "previous_session_id": previous.ID})
			}
		}
		for _, key := range sortedSnapshotKeys(oldByKey) {
			asset := oldByKey[key]
			if newByKey[key] == nil {
				changes = append(changes, map[string]any{"kind": "not_observed_in_latest_snapshot", "key": key, "url": asset.URL, "host": asset.Host, "observed_at": current.CreatedAt, "session_id": current.ID, "previous_session_id": previous.ID})
			}
		}
		current, newByKey = previous, oldByKey
		return nil
	})
	if err != nil {
		if errors.Is(err, core.ErrProjectNotFound) {
			writeProjectStorageError(w, err)
		} else {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("asset timeline history: %v", err))
		}
		return
	}
	writeJSON(w, 200, map[string]any{"project_id": projectID, "snapshots": snapshots, "changes": changes, "missing_is_not_confirmed_removal": true})
}

func sortedSnapshotKeys(assets map[string]*models.Asset) []string {
	keys := make([]string, 0, len(assets))
	for key := range assets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func buildReconWatchRequest(ctx context.Context, projectID int, policy projectAutoJSPolicy, settings reconWatchSettings) (searchReq, error) {
	request := searchReq{ProjectID: projectID, Targets: append([]string(nil), policy.roots...), Sources: settings.Sources, Probe: true, AutoJS: settings.AutoJS, DNSBrute: settings.DNSBrute, FingerprintPivot: settings.FingerprintPivot, ReconLoop: settings.ReconLoop, DynamicJS: settings.DynamicJS}
	seen := map[string]bool{}
	for _, root := range request.Targets {
		seen[root] = true
	}
	err := core.WalkProjectSessionHistory(ctx, projectID, reconWatchHistoryPageSize, func(_ core.Session, observations []*models.Asset) error {
		for _, asset := range observations {
			address := pivotAssetURL(asset)
			parsed, parseErr := url.Parse(address)
			if parseErr != nil || !hostWithinAutoJSScope(parsed.Hostname(), policy.roots) || policy.excluded(address) {
				continue
			}
			parsed.Path = "/"
			parsed.RawPath = ""
			parsed.RawQuery = ""
			parsed.ForceQuery = false
			parsed.Fragment = ""
			parsed.User = nil
			origin := parsed.String()
			if !seen[origin] {
				seen[origin] = true
				request.Targets = append(request.Targets, origin)
			}
		}
		return nil
	})
	if err != nil {
		return searchReq{}, fmt.Errorf("scheduled revisit history: %w", err)
	}
	return request, nil
}

func (s *server) startReconWatchWorker() context.CancelFunc {
	ctx, cancel := context.WithCancel(context.Background())
	if !s.dbReady || s.collectionPaused {
		return cancel
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.dispatchDueReconWatches(now)
			}
		}
	}()
	return cancel
}

func (s *server) dispatchDueReconWatches(now time.Time) {
	if s.collectionPaused {
		return
	}
	if active, err := core.ListRunningTaskCheckpoints(); err == nil && len(active) > 0 {
		return
	}
	items, err := core.DueReconWatches(now)
	if err != nil {
		return
	}
	for _, item := range items {
		if active, err := core.ListRunningTaskCheckpoints(); err == nil && len(active) > 0 {
			return
		}
		if item.LastRunID != "" {
			if checkpoint, err := core.LoadTaskCheckpoint(item.LastRunID); err == nil && (checkpoint.Status == "running" || checkpoint.Status == "queued" || checkpoint.Status == "interrupted") {
				continue
			}
		}
		_, policy, err := loadProjectAutoJSPolicy(item.ProjectID)
		if err != nil || len(policy.roots) == 0 {
			continue
		}
		project, err := core.GetProject(item.ProjectID)
		if err != nil || project.Status != "active" {
			continue
		}
		var settings reconWatchSettings
		if json.Unmarshal(item.Settings, &settings) != nil {
			continue
		}
		claimed, err := core.ClaimReconWatch(item, now)
		if err != nil || !claimed {
			continue
		}
		request, historyErr := buildReconWatchRequest(context.Background(), item.ProjectID, policy, settings)
		if historyErr != nil {
			if err := core.FinishReconWatchDispatch(item.ProjectID, item.LastRunID, historyErr.Error()); err != nil {
				log.Printf("[recon-watch] project=%d: %v; record dispatch error: %v", item.ProjectID, historyErr, err)
			}
			continue
		}
		body, _ := json.Marshal(request)
		response := httptest.NewRecorder()
		s.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(body)))
		var started struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(response.Body.Bytes(), &started)
		message := ""
		if response.Code != http.StatusAccepted {
			message = "scheduled collection could not be started"
		}
		_ = core.FinishReconWatchDispatch(item.ProjectID, started.ID, message)
	}
}
