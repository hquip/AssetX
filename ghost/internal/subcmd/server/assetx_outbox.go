package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

const (
	assetXOutboxKindIngest      = "ingest"
	assetXOutboxKindRuleMatches = "rule_matches"
	assetXOutboxInterval        = 15 * time.Second
	assetXOutboxLease           = 5 * time.Minute
	assetXOutboxClaimLimit      = 1
	assetXOutboxRequestLimit    = 64 << 10
)

var credentialTextPattern = regexp.MustCompile(`(?i)(authorization|proxy-authorization|set-cookie|cookie|assetx[_-]?token)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;}]+)`)
var assetXHTTPErrorBodyPattern = regexp.MustCompile(`(?i)(AssetX HTTP [0-9]{3}):[^\r\n]*`)

// assetXHTTPStatusPattern 从 PlatformClient 的 "AssetX HTTP <code>: ..." 错误里提取状态码。
var assetXHTTPStatusPattern = regexp.MustCompile(`AssetX HTTP ([0-9]{3})`)

type assetXRuleMatchesPayload struct {
	Matches []hae.ReportMatch `json:"matches"`
}

type assetXOutboxRuntime struct {
	processMu sync.Mutex
	lifeMu    sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	wake      chan struct{}
}

type assetXOutboxFlushSummary struct {
	Processed int `json:"processed"`
	Delivered int `json:"delivered"`
	Failed    int `json:"failed"`
	Dead      int `json:"dead"`
}

type assetXOutboxItemResponse struct {
	ID          int64      `json:"id"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	Attempts    int        `json:"attempts"`
	AvailableAt time.Time  `json:"available_at"`
	LeaseUntil  *time.Time `json:"lease_until,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
}

func (s *server) registerAssetXOutboxRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/assetx/outbox/status", s.handleAssetXOutboxStatus)
	mux.HandleFunc("/api/assetx/outbox/retry", s.handleAssetXOutboxRetry)
	mux.HandleFunc("/api/assetx/outbox/flush", s.handleAssetXOutboxFlush)
	mux.HandleFunc("/api/assetx/outbox", s.handleAssetXOutboxList)
}

func (s *server) enqueueAssetXOutbox(kind string, payload any) (core.AssetXOutboxItem, error) {
	if !s.dbReady {
		return core.AssetXOutboxItem{}, errors.New("history database is unavailable")
	}
	plaintext, err := s.marshalAssetXOutboxPayload(payload)
	if err != nil {
		return core.AssetXOutboxItem{}, err
	}
	if !s.assetXPlatformEnabled() {
		return core.AssetXOutboxItem{}, errors.New("AssetX integration is not configured")
	}
	encoded, err := s.ruleRuntime.platform.SealOutboxPayload(kind, plaintext)
	if err != nil {
		return core.AssetXOutboxItem{}, fmt.Errorf("encrypt AssetX outbox payload: %w", err)
	}
	digest := sha256.Sum256(append(append([]byte(kind), 0), plaintext...))
	item, err := core.EnqueueAssetXOutbox(kind, encoded, fmt.Sprintf("%x", digest[:]))
	if err != nil {
		return core.AssetXOutboxItem{}, err
	}
	s.signalAssetXOutboxWorker()
	return item, nil
}

func assetXOutboxItemQueued(item core.AssetXOutboxItem) bool {
	return item.ID > 0 && item.Status != "delivered" && item.Status != "dead"
}

func (s *server) marshalAssetXOutboxPayload(payload any) (json.RawMessage, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode AssetX outbox payload: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode AssetX outbox payload: %w", err)
	}
	secrets := []string{strings.TrimSpace(os.Getenv("ASSETX_TOKEN")), strings.TrimSpace(s.authToken)}
	value = scrubAssetXCredentials(value, secrets)
	clean, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode sanitized AssetX outbox payload: %w", err)
	}
	if err := validateAssetXOutboxPayload(clean, secrets); err != nil {
		return nil, err
	}
	return clean, nil
}

func scrubAssetXCredentials(value any, secrets []string) any {
	switch current := value.(type) {
	case map[string]any:
		clean := make(map[string]any, len(current))
		for key, child := range current {
			if isAssetXCredentialKey(key) {
				continue
			}
			clean[key] = scrubAssetXCredentials(child, secrets)
		}
		return clean
	case []any:
		clean := make([]any, len(current))
		for index, child := range current {
			clean[index] = scrubAssetXCredentials(child, secrets)
		}
		return clean
	case string:
		for _, secret := range secrets {
			if secret != "" {
				current = strings.ReplaceAll(current, secret, "[REDACTED]")
			}
		}
		return current
	default:
		return value
	}
}

func isAssetXCredentialKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	normalized = strings.NewReplacer("-", "", "_", "", " ", "").Replace(normalized)
	switch normalized {
	case "authorization", "proxyauthorization", "cookie", "setcookie", "assetxtoken":
		return true
	default:
		return false
	}
}

func validateAssetXOutboxPayload(payload []byte, secrets []string) error {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return fmt.Errorf("validate AssetX outbox payload: %w", err)
	}
	if containsAssetXCredentialKey(value) {
		return errors.New("AssetX outbox payload contains a transport credential field")
	}
	text := string(payload)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			return errors.New("AssetX outbox payload contains a transport credential value")
		}
	}
	return nil
}

func containsAssetXCredentialKey(value any) bool {
	switch current := value.(type) {
	case map[string]any:
		for key, child := range current {
			if isAssetXCredentialKey(key) || containsAssetXCredentialKey(child) {
				return true
			}
		}
	case []any:
		for _, child := range current {
			if containsAssetXCredentialKey(child) {
				return true
			}
		}
	}
	return false
}

// assetXOutboxErrorIsPermanent 判断投递错误是否为 X 端确定性客户端错误（4xx，除 429）。
// 这类错误重发同样 payload 必然同样被拒（如 400 参数校验失败），无限重试只会空转刷屏，
// 应直接判死；需要时可经 /api/assetx/outbox/retry 手动重投。429（限流）与 5xx、网络/
// 超时等瞬时错误不在此列，照常退避重试。
func assetXOutboxErrorIsPermanent(err error) bool {
	if err == nil {
		return false
	}
	match := assetXHTTPStatusPattern.FindStringSubmatch(err.Error())
	if match == nil {
		return false
	}
	code, convErr := strconv.Atoi(match[1])
	if convErr != nil {
		return false
	}
	return code >= 400 && code < 500 && code != http.StatusTooManyRequests
}

func (s *server) safeAssetXError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	for _, secret := range []string{strings.TrimSpace(os.Getenv("ASSETX_TOKEN")), strings.TrimSpace(s.authToken)} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	message = credentialTextPattern.ReplaceAllString(message, "$1$2[REDACTED]")
	message = assetXHTTPErrorBodyPattern.ReplaceAllString(message, "$1")
	message = strings.ToValidUTF8(message, "?")
	if len(message) > 8<<10 {
		message = strings.ToValidUTF8(message[:8<<10], "?")
	}
	return message
}

func (s *server) startAssetXOutboxWorker() {
	if s.collectionPaused || !s.dbReady || !s.assetXPlatformEnabled() {
		return
	}
	if s.assetXOutbox == nil {
		s.assetXOutbox = &assetXOutboxRuntime{wake: make(chan struct{}, 1)}
	}
	runtime := s.assetXOutbox
	runtime.lifeMu.Lock()
	defer runtime.lifeMu.Unlock()
	if runtime.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	runtime.cancel = cancel
	runtime.done = make(chan struct{})
	go s.runAssetXOutboxWorker(ctx, runtime.done)
}

func (s *server) stopAssetXOutboxWorker() {
	if s.assetXOutbox == nil {
		return
	}
	runtime := s.assetXOutbox
	runtime.lifeMu.Lock()
	cancel, done := runtime.cancel, runtime.done
	runtime.cancel = nil
	runtime.done = nil
	runtime.lifeMu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	if done != nil {
		<-done
	}
}

func (s *server) signalAssetXOutboxWorker() {
	if s.assetXOutbox == nil || s.assetXOutbox.wake == nil {
		return
	}
	select {
	case s.assetXOutbox.wake <- struct{}{}:
	default:
	}
}

func (s *server) runAssetXOutboxWorker(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	s.flushAssetXOutboxLogged(ctx)
	ticker := time.NewTicker(assetXOutboxInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.flushAssetXOutboxLogged(ctx)
		case <-s.assetXOutbox.wake:
			s.flushAssetXOutboxLogged(ctx)
		}
	}
}

func (s *server) flushAssetXOutboxLogged(ctx context.Context) {
	if _, err := s.flushAssetXOutbox(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("[assetx] WARN flush outbox: %s", s.safeAssetXError(err))
	}
}

func (s *server) flushAssetXOutbox(ctx context.Context) (assetXOutboxFlushSummary, error) {
	var summary assetXOutboxFlushSummary
	if !s.dbReady {
		return summary, errors.New("history database is unavailable")
	}
	if !s.assetXPlatformEnabled() {
		return summary, errors.New("AssetX integration is not configured")
	}
	if s.assetXOutbox == nil {
		s.assetXOutbox = &assetXOutboxRuntime{wake: make(chan struct{}, 1)}
	}
	s.assetXOutbox.processMu.Lock()
	defer s.assetXOutbox.processMu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		items, err := core.ClaimDueAssetXOutbox(assetXOutboxClaimLimit, assetXOutboxLease)
		if err != nil {
			return summary, err
		}
		if len(items) == 0 {
			return summary, nil
		}
		for _, item := range items {
			summary.Processed++
			err := s.deliverAssetXOutboxItem(ctx, item)
			if err == nil {
				if markErr := core.MarkAssetXOutboxDelivered(item.ID); markErr != nil {
					return summary, fmt.Errorf("mark AssetX outbox %d delivered: %w", item.ID, markErr)
				}
				summary.Delivered++
				continue
			}
			safeErr := s.safeAssetXError(err)
			if errors.Is(err, hae.ErrOutboxPayloadDecrypt) {
				if markErr := core.MarkAssetXOutboxDead(item.ID, safeErr); markErr != nil {
					return summary, fmt.Errorf("mark AssetX outbox %d dead: %w", item.ID, markErr)
				}
				summary.Dead++
				log.Printf("[assetx] WARN outbox id=%d kind=%s is unreadable after token rotation; marked dead", item.ID, item.Kind)
				continue
			}
			if assetXOutboxErrorIsPermanent(err) {
				// 4xx（除 429）是确定性客户端错误：重发同样 payload 必然同样被拒，
				// 无限重试只会空转刷屏。直接判死，需要时经 retry 端点手动重投。
				if markErr := core.MarkAssetXOutboxDead(item.ID, safeErr); markErr != nil {
					return summary, fmt.Errorf("mark AssetX outbox %d dead: %w", item.ID, markErr)
				}
				summary.Dead++
				log.Printf("[assetx] WARN outbox delivery id=%d kind=%s attempt=%d rejected by AssetX (client error, not retrying): %s", item.ID, item.Kind, item.Attempts, safeErr)
				continue
			}
			if markErr := core.MarkAssetXOutboxFailed(item.ID, safeErr, 0); markErr != nil {
				return summary, fmt.Errorf("mark AssetX outbox %d failed: %w", item.ID, markErr)
			}
			if item.Attempts >= 10 {
				summary.Dead++
			} else {
				summary.Failed++
			}
			log.Printf("[assetx] WARN outbox delivery id=%d kind=%s attempt=%d: %s", item.ID, item.Kind, item.Attempts, safeErr)
		}
	}
}

func (s *server) deliverAssetXOutboxItem(ctx context.Context, item core.AssetXOutboxItem) error {
	if s.ruleRuntime == nil || s.ruleRuntime.platform == nil || !s.ruleRuntime.platform.Enabled() {
		return errors.New("AssetX integration is not configured")
	}
	switch item.Kind {
	case assetXOutboxKindIngest:
		plaintext, err := s.ruleRuntime.platform.OpenOutboxPayload(item.Kind, item.Payload)
		if err != nil {
			return err
		}
		var history historicalJSReplayReference
		var savedJS savedJSDelivery
		if err := json.Unmarshal(plaintext, &savedJS); err != nil {
			return err
		}
		if savedJS.RunID > 0 {
			return s.deliverSavedJS(ctx, item, savedJS)
		}
		if err := json.Unmarshal(plaintext, &history); err != nil {
			return err
		}
		if history.HistoricalJSRunID > 0 {
			return s.deliverHistoricalJSReplay(ctx, item, history)
		}
		var saved assetXSavedSessionPayload
		if err := json.Unmarshal(plaintext, &saved); err != nil {
			return err
		}
		if saved.SavedSessionID > 0 {
			assets, err := core.LoadSession(saved.SavedSessionID)
			if err != nil {
				return err
			}
			// Bind references to their original session and run. Never silently
			// deliver an empty result if the referenced session was removed.
			session, err := core.GetSession(saved.SavedSessionID)
			if err != nil {
				return err
			}
			var meta map[string]any
			if err := json.Unmarshal([]byte(session.Meta), &meta); err != nil {
				return err
			}
			if saved.Request.Task == nil || meta["run_id"] != saved.Request.Task.ExtID {
				return errors.New("saved delivery session no longer matches its original task")
			}
			saved.Request.Assets = ghostAssetsForAssetX(assets, saved.ObservedAt)
			if len(saved.Request.Assets) != saved.Expected {
				return errors.New("saved delivery asset count changed")
			}
			deliveryCtx, cancel := context.WithTimeout(ctx, assetXDeliveryTimeout(saved.Expected-saved.Offset))
			defer cancel()
			_, err = s.ruleRuntime.platform.IngestWithProgress(deliveryCtx, saved.Request, saved.Offset, saved.Result, func(offset int, result hae.IngestResult) error {
				saved.Offset, saved.Result = offset, result
				metadata := saved
				metadata.Request.Assets = nil
				plaintext, err := s.marshalAssetXOutboxPayload(metadata)
				if err != nil {
					return err
				}
				sealed, err := s.ruleRuntime.platform.SealOutboxPayload(item.Kind, plaintext)
				if err != nil {
					return err
				}
				return core.UpdateAssetXOutboxPayload(item.ID, sealed)
			})
			return err
		}
		var request hae.IngestRequest
		if err := json.Unmarshal(plaintext, &request); err != nil {
			return fmt.Errorf("decode ingest payload: %w", err)
		}
		if err := canonicalizeAssetXJSRequest(&request); err != nil {
			return err
		}
		deliveryCtx, cancel := context.WithTimeout(ctx, assetXDeliveryTimeout(len(request.Assets)))
		defer cancel()
		result, err := s.ruleRuntime.platform.Ingest(deliveryCtx, request)
		if err == nil && (result.Rejected > 0 || result.Inserted+result.Updated+result.Skipped != len(request.Assets)) {
			return fmt.Errorf("X did not accept all queued assets: accepted=%d rejected=%d expected=%d", result.Inserted+result.Updated+result.Skipped, result.Rejected, len(request.Assets))
		}
		return err
	case assetXOutboxKindRuleMatches:
		plaintext, err := s.ruleRuntime.platform.OpenOutboxPayload(item.Kind, item.Payload)
		if err != nil {
			return err
		}
		var request assetXRuleMatchesPayload
		if err := json.Unmarshal(plaintext, &request); err != nil {
			return fmt.Errorf("decode rule-match payload: %w", err)
		}
		for i := range request.Matches {
			m := &request.Matches[i]
			m.RuleKey = postgresReportText(m.RuleKey)
			m.Group = postgresReportText(m.Group)
			m.Name = postgresReportText(m.Name)
			m.Host = postgresReportText(m.Host)
			m.URL = postgresReportText(m.URL)
			m.Scope = postgresReportText(m.Scope)
			m.MatchedValue = core.LimitJSFindingValue(postgresReportText(m.MatchedValue))
		}
		deliveryCtx, cancel := context.WithTimeout(ctx, assetXRuleReportTimeout(len(request.Matches)))
		defer cancel()
		_, err = s.ruleRuntime.platform.Report(deliveryCtx, request.Matches)
		return err
	default:
		return fmt.Errorf("unsupported AssetX outbox kind %q", item.Kind)
	}
}

// Previously saved JS snapshots used only a local numeric child ID. Resolve
// their parent before replaying, so one Ghost cannot overwrite another's task.
func canonicalizeAssetXJSRequest(request *hae.IngestRequest) error {
	if request.Task == nil {
		return nil
	}
	raw, ok := request.Task.Raw.(map[string]any)
	if !ok || raw["entrypoint"] != "js-intel" || !strings.HasPrefix(request.Task.ExtID, "ghost-js-") {
		return nil
	}
	id, err := strconv.Atoi(strings.TrimPrefix(request.Task.ExtID, "ghost-js-"))
	if err != nil || id <= 0 {
		return nil // Already namespaced, or not a numeric legacy JS identifier.
	}
	project, ok := raw["ghost_project_id"].(float64)
	if !ok || project <= 0 {
		return errors.New("legacy JS snapshot has no verified project identity")
	}
	run, err := core.GetProjectJSRunMeta(int(project), id)
	if err != nil {
		return fmt.Errorf("resolve legacy JS snapshot identity: %w", err)
	}
	request.Task.ExtID = assetXJSRunExtID(run)
	raw["ghost_source_run_id"] = run.SourceRunID
	return nil
}

func (s *server) assetXPlatformEnabled() bool {
	return s.ruleRuntime != nil && s.ruleRuntime.platform != nil && s.ruleRuntime.platform.Enabled()
}

func (s *server) handleAssetXOutboxStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.dbReady {
		writeError(w, http.StatusServiceUnavailable, "history database is unavailable")
		return
	}
	stats, err := core.GetAssetXOutboxStats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.safeAssetXError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        s.assetXPlatformEnabled(),
		"worker_running": s.assetXOutboxWorkerRunning(),
		"stats":          stats,
	})
}

func (s *server) handleAssetXOutboxList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.dbReady {
		writeError(w, http.StatusServiceUnavailable, "history database is unavailable")
		return
	}
	page := positiveQueryInt(r, "page", 1)
	pageSize := positiveQueryInt(r, "page_size", 30)
	result, err := core.ListAssetXOutbox(strings.TrimSpace(r.URL.Query().Get("status")), page, pageSize)
	if err != nil {
		writeError(w, http.StatusBadRequest, s.safeAssetXError(err))
		return
	}
	items := make([]assetXOutboxItemResponse, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, s.assetXOutboxPublicItem(item))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "page": result.Page, "page_size": result.PageSize,
		"total": result.Total, "total_pages": result.TotalPages,
	})
}

func (s *server) handleAssetXOutboxRetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.dbReady {
		writeError(w, http.StatusServiceUnavailable, "history database is unavailable")
		return
	}
	var request struct {
		ID *int64 `json:"id"`
	}
	if err := decodeOptionalStrictJSON(r.Body, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	count := 0
	var err error
	if request.ID != nil {
		if *request.ID <= 0 {
			writeError(w, http.StatusBadRequest, "id must be positive")
			return
		}
		err = core.RetryAssetXOutbox(*request.ID)
		if err == nil {
			count = 1
		}
	} else {
		count, err = core.RetryAllAssetXOutbox()
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, s.safeAssetXError(err))
		return
	}
	s.signalAssetXOutboxWorker()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "retried": count})
}

func (s *server) handleAssetXOutboxFlush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.dbReady {
		writeError(w, http.StatusServiceUnavailable, "history database is unavailable")
		return
	}
	if !s.assetXPlatformEnabled() {
		writeError(w, http.StatusServiceUnavailable, "AssetX integration is not configured")
		return
	}
	result, err := s.flushAssetXOutbox(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.safeAssetXError(err))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *server) assetXOutboxWorkerRunning() bool {
	if s.assetXOutbox == nil {
		return false
	}
	s.assetXOutbox.lifeMu.Lock()
	defer s.assetXOutbox.lifeMu.Unlock()
	return s.assetXOutbox.cancel != nil
}

func (s *server) assetXOutboxPublicItem(item core.AssetXOutboxItem) assetXOutboxItemResponse {
	lastError := ""
	if item.LastError != "" {
		lastError = s.safeAssetXError(errors.New(item.LastError))
	}
	return assetXOutboxItemResponse{
		ID: item.ID, Kind: item.Kind, Status: item.Status,
		Attempts: item.Attempts, AvailableAt: item.AvailableAt, LeaseUntil: item.LeaseUntil,
		LastError: lastError, CreatedAt: item.CreatedAt, UpdatedAt: item.UpdatedAt,
		DeliveredAt: item.DeliveredAt,
	}
}

func positiveQueryInt(r *http.Request, name string, fallback int) int {
	value := strings.TrimSpace(r.URL.Query().Get(name))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return fallback
	}
	return parsed
}

func decodeOptionalStrictJSON(body io.Reader, output any) error {
	decoder := json.NewDecoder(io.LimitReader(body, assetXOutboxRequestLimit+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}
