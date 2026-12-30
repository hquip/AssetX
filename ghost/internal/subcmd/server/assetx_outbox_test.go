package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

const (
	outboxTestToken          = "assetx-super-secret-token"
	outboxTestBusinessSecret = "hae-customer-api-secret-7f47"
	outboxTestCookie         = "session-cookie-private-91ac"
)

type assetXOutboxEndpoint struct {
	mode       atomic.Int32
	retryCalls atomic.Int32
	mu         sync.Mutex
	delivered  [][]byte
}

func (endpoint *assetXOutboxEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/ingest" && r.URL.Path != "/api/v1/rule-matches" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	switch endpoint.mode.Load() {
	case 0:
		http.Error(w, `Authorization=Bearer `+outboxTestToken+`; Cookie=`+outboxTestCookie+`; value=`+outboxTestBusinessSecret, http.StatusBadRequest)
		return
	case 1:
		switch endpoint.retryCalls.Add(1) {
		case 1:
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		case 2:
			http.Error(w, "temporary failure", http.StatusServiceUnavailable)
			return
		}
	}
	endpoint.mu.Lock()
	endpoint.delivered = append(endpoint.delivered, append([]byte(nil), body...))
	endpoint.mu.Unlock()
	if r.URL.Path == "/api/v1/ingest" {
		var request hae.IngestRequest
		_ = json.Unmarshal(body, &request)
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(request.Assets), Total: len(request.Assets)})
		return
	}
	var request assetXRuleMatchesPayload
	_ = json.Unmarshal(body, &request)
	_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(request.Matches), Total: len(request.Matches)})
}

func setupAssetXOutboxTestDB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(workingDir) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
}

func newAssetXOutboxTestServer(t *testing.T, platformURL, token string) *server {
	t.Helper()
	engine := hae.New()
	platform, err := hae.NewPlatformClient(engine, hae.PlatformConfig{
		URL: platformURL, Token: token, Source: "ghost", HTTPTimeout: time.Second, MatchBatch: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &server{
		dbReady: true, authToken: "ghost-dashboard-token",
		ruleRuntime:  &haeRuntime{engine: engine, platform: platform},
		assetXOutbox: &assetXOutboxRuntime{wake: make(chan struct{}, 1)},
	}
}

func outboxIngestFixture() hae.IngestRequest {
	return hae.IngestRequest{
		Source: "ghost",
		Assets: []hae.IngestAsset{{
			Type: "javascript", Host: "app.example", URL: "https://app.example/app.js",
			Extra: map[string]any{
				"business_evidence": outboxTestBusinessSecret,
				"headers": map[string]any{
					"Authorization": "Bearer " + outboxTestToken,
					"Cookie":        outboxTestCookie,
				},
			},
		}},
	}
}

func TestAssetXOutboxEncryptsDeduplicatesReplaysAndHidesPayloadAPI(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	t.Setenv("ASSETX_TOKEN", outboxTestToken)
	endpoint := &assetXOutboxEndpoint{}
	platform := httptest.NewServer(endpoint)
	defer platform.Close()
	srv := newAssetXOutboxTestServer(t, platform.URL, outboxTestToken)

	request := outboxIngestFixture()
	const concurrentCalls = 6
	summaries := make(chan assetXIngestSummary, concurrentCalls)
	var callers sync.WaitGroup
	for i := 0; i < concurrentCalls; i++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			summaries <- srv.ingestAssetX(request)
		}()
	}
	callers.Wait()
	close(summaries)
	var ingestOutboxID int64
	for summary := range summaries {
		if !summary.Enabled || !summary.Queued || summary.OutboxID < 1 || strings.Contains(summary.Error, outboxTestToken) || strings.Contains(summary.Error, outboxTestBusinessSecret) {
			t.Fatalf("unsafe or incomplete ingest summary: %+v", summary)
		}
		if ingestOutboxID == 0 {
			ingestOutboxID = summary.OutboxID
		} else if summary.OutboxID != ingestOutboxID {
			t.Fatalf("unstable dedup ids: got=%d want=%d", summary.OutboxID, ingestOutboxID)
		}
	}

	crawl := &jscrawl.Result{Pages: []*jscrawl.Page{{
		URL: "https://app.example/app.js", Status: http.StatusOK, ContentType: "application/javascript", BodyLen: 100,
		HaEMatches: []hae.Match{{RuleKey: "secret-rule", Group: "Secrets", Name: "API Key", Scope: "response body", MatchedValue: outboxTestBusinessSecret}},
	}}}
	report := srv.reportHaECrawl(crawl, map[string]any{
		"Authorization": "Bearer " + outboxTestToken,
		"Cookie":        outboxTestCookie,
		"entrypoint":    "outbox-test",
	})
	if !report.Enabled || !report.Queued || report.OutboxID < 1 || report.OutboxID == ingestOutboxID || strings.Contains(report.Error, outboxTestBusinessSecret) {
		t.Fatalf("unsafe or incomplete report summary: %+v", report)
	}

	db, err := sql.Open("sqlite", core.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT CAST(payload AS TEXT),last_error FROM assetx_outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	stored := 0
	for rows.Next() {
		var payload, lastError string
		if err := rows.Scan(&payload, &lastError); err != nil {
			t.Fatal(err)
		}
		stored++
		if !strings.Contains(payload, `"version":1`) || !strings.Contains(payload, `"nonce"`) || !strings.Contains(payload, `"ciphertext"`) {
			t.Fatalf("payload is not an encrypted envelope: %s", payload)
		}
		for _, forbidden := range []string{outboxTestToken, outboxTestBusinessSecret, outboxTestCookie, "Authorization", "Cookie"} {
			if strings.Contains(payload, forbidden) || strings.Contains(lastError, forbidden) {
				t.Fatalf("SQLite leaked %q: payload=%s error=%s", forbidden, payload, lastError)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if stored != 2 {
		t.Fatalf("stored rows=%d want 2 deduplicated records", stored)
	}

	mux := http.NewServeMux()
	srv.registerAssetXOutboxRoutes(mux)
	srv.registerHaERoutes(mux)
	secured := srv.withAuth(mux)
	unauthorized := httptest.NewRecorder()
	secured.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/assetx/outbox", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized list status=%d", unauthorized.Code)
	}
	listRequest := httptest.NewRequest(http.MethodGet, "/api/assetx/outbox?page=1&page_size=20", nil)
	listRequest.Header.Set("Authorization", "Bearer ghost-dashboard-token")
	listed := httptest.NewRecorder()
	secured.ServeHTTP(listed, listRequest)
	if listed.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	for _, forbidden := range []string{"payload", "ciphertext", outboxTestToken, outboxTestBusinessSecret, outboxTestCookie} {
		if strings.Contains(listed.Body.String(), forbidden) {
			t.Fatalf("outbox API leaked %q: %s", forbidden, listed.Body.String())
		}
	}
	statusRequest := httptest.NewRequest(http.MethodGet, "/api/assetx/outbox/status", nil)
	statusRequest.Header.Set("Authorization", "Bearer ghost-dashboard-token")
	status := httptest.NewRecorder()
	secured.ServeHTTP(status, statusRequest)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"pending":2`) {
		t.Fatalf("status code=%d body=%s", status.Code, status.Body.String())
	}
	haeStatusRequest := httptest.NewRequest(http.MethodGet, "/api/hae/status", nil)
	haeStatusRequest.Header.Set("Authorization", "Bearer ghost-dashboard-token")
	haeStatus := httptest.NewRecorder()
	secured.ServeHTTP(haeStatus, haeStatusRequest)
	if haeStatus.Code != http.StatusOK {
		t.Fatalf("HaE status code=%d body=%s", haeStatus.Code, haeStatus.Body.String())
	}
	for _, forbidden := range []string{outboxTestToken, outboxTestBusinessSecret, outboxTestCookie, "Bearer " + outboxTestToken} {
		if strings.Contains(haeStatus.Body.String(), forbidden) {
			t.Fatalf("HaE status leaked %q: %s", forbidden, haeStatus.Body.String())
		}
	}

	endpoint.mode.Store(1)
	result, err := srv.flushAssetXOutbox(context.Background())
	if err != nil || result.Delivered != 2 || result.Failed != 0 || result.Dead != 0 {
		t.Fatalf("flush=%+v err=%v", result, err)
	}
	if endpoint.retryCalls.Load() < 3 {
		t.Fatalf("429/5xx retry calls=%d", endpoint.retryCalls.Load())
	}
	endpoint.mu.Lock()
	deliveredBodies := append([][]byte(nil), endpoint.delivered...)
	endpoint.mu.Unlock()
	if len(deliveredBodies) != 2 {
		t.Fatalf("delivered request bodies=%d", len(deliveredBodies))
	}
	joined := string(bytes.Join(deliveredBodies, nil))
	if !strings.Contains(joined, outboxTestBusinessSecret) {
		t.Fatalf("encrypted business payload was not restored: %s", joined)
	}
	if strings.Contains(joined, outboxTestCookie) || strings.Contains(joined, `"Authorization"`) || strings.Contains(joined, `"Cookie"`) {
		t.Fatalf("transport credential evidence was replayed: %s", joined)
	}
	directSuccess := outboxIngestFixture()
	directSuccess.Assets[0].URL = "https://app.example/direct-success.js"
	successSummary := srv.ingestAssetX(directSuccess)
	if successSummary.Queued || successSummary.OutboxID != 0 || successSummary.Error != "" || successSummary.Inserted != 1 {
		t.Fatalf("successful delivery entered outbox: %+v", successSummary)
	}
	stats, err := core.GetAssetXOutboxStats()
	if err != nil || stats.Delivered != 2 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
}

func TestAssetXOutboxQueuesNetworkFailure(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	srv := newAssetXOutboxTestServer(t, closedURL, outboxTestToken)
	summary := srv.ingestAssetX(outboxIngestFixture())
	if !summary.Queued || summary.OutboxID < 1 || summary.Error == "" {
		t.Fatalf("network failure summary=%+v", summary)
	}
	stats, err := core.GetAssetXOutboxStats()
	if err != nil || stats.Pending+stats.Failed != 1 {
		t.Fatalf("stats=%+v err=%v", stats, err)
	}
	engine := hae.New()
	disabledPlatform, err := hae.NewPlatformClient(engine, hae.PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	disabled := &server{
		dbReady: true, ruleRuntime: &haeRuntime{engine: engine, platform: disabledPlatform},
		assetXOutbox: &assetXOutboxRuntime{wake: make(chan struct{}, 1)},
	}
	disabled.startAssetXOutboxWorker()
	if disabled.assetXOutboxWorkerRunning() {
		t.Fatal("worker started without an AssetX configuration")
	}
	time.Sleep(20 * time.Millisecond)
	page, err := core.ListAssetXOutbox("", 1, 10)
	if err != nil || len(page.Items) != 1 || page.Items[0].Attempts != 0 {
		t.Fatalf("unconfigured worker claimed queue: page=%+v err=%v", page, err)
	}
	mux := http.NewServeMux()
	disabled.registerAssetXOutboxRoutes(mux)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/assetx/outbox/flush", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured flush status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAssetXOutboxStaleLeaseRecoveryAndTokenRotation(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	endpoint := &assetXOutboxEndpoint{}
	platform := httptest.NewServer(endpoint)
	defer platform.Close()
	original := newAssetXOutboxTestServer(t, platform.URL, outboxTestToken)
	summary := original.ingestAssetX(outboxIngestFixture())
	if !summary.Queued {
		t.Fatalf("initial queue summary=%+v", summary)
	}
	claimed, err := core.ClaimDueAssetXOutbox(1, time.Millisecond)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	time.Sleep(10 * time.Millisecond)
	endpoint.mode.Store(2)
	restarted := newAssetXOutboxTestServer(t, platform.URL, outboxTestToken)
	restarted.startAssetXOutboxWorker()
	t.Cleanup(restarted.stopAssetXOutboxWorker)
	waitForOutboxStatus(t, 3*time.Second, func(stats core.AssetXOutboxStats) bool { return stats.Delivered == 1 })
	restarted.stopAssetXOutboxWorker()

	endpoint.mode.Store(0)
	second := outboxIngestFixture()
	second.Assets[0].URL = "https://app.example/rotated.js"
	rotating := original.ingestAssetX(second)
	if !rotating.Queued {
		t.Fatalf("rotation queue summary=%+v", rotating)
	}
	endpoint.mode.Store(2)
	wrongToken := newAssetXOutboxTestServer(t, platform.URL, "rotated-assetx-token")
	flushed, err := wrongToken.flushAssetXOutbox(context.Background())
	if err != nil || flushed.Dead != 1 {
		t.Fatalf("rotated token flush=%+v err=%v", flushed, err)
	}
	retryMux := http.NewServeMux()
	original.registerAssetXOutboxRoutes(retryMux)
	retry := httptest.NewRecorder()
	retryMux.ServeHTTP(retry, httptest.NewRequest(http.MethodPost, "/api/assetx/outbox/retry", strings.NewReader(fmt.Sprintf(`{"id":%d}`, rotating.OutboxID))))
	if retry.Code != http.StatusOK {
		t.Fatalf("specific retry status=%d body=%s", retry.Code, retry.Body.String())
	}
	flushed, err = original.flushAssetXOutbox(context.Background())
	if err != nil || flushed.Delivered != 1 {
		t.Fatalf("manual recovery flush=%+v err=%v", flushed, err)
	}
}

func TestAssetXOutboxDeadAfterTenAttemptsAndManualAPIReplay(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	endpoint := &assetXOutboxEndpoint{}
	platform := httptest.NewServer(endpoint)
	defer platform.Close()
	srv := newAssetXOutboxTestServer(t, platform.URL, outboxTestToken)
	queued := srv.ingestAssetX(outboxIngestFixture())
	if !queued.Queued {
		t.Fatalf("queue summary=%+v", queued)
	}

	db, err := sql.Open("sqlite", core.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for attempt := 1; attempt <= 10; attempt++ {
		flushed, err := srv.flushAssetXOutbox(context.Background())
		if err != nil || flushed.Processed != 1 {
			t.Fatalf("attempt %d flush=%+v err=%v", attempt, flushed, err)
		}
		if attempt < 10 {
			if _, err := db.Exec(`UPDATE assetx_outbox SET status='failed',available_at='1970-01-01T00:00:00Z',lease_until=NULL WHERE id=?`, queued.OutboxID); err != nil {
				t.Fatal(err)
			}
		}
	}
	stats, err := core.GetAssetXOutboxStats()
	if err != nil || stats.Dead != 1 {
		t.Fatalf("dead stats=%+v err=%v", stats, err)
	}

	endpoint.mode.Store(2)
	mux := http.NewServeMux()
	srv.registerAssetXOutboxRoutes(mux)
	retry := httptest.NewRecorder()
	mux.ServeHTTP(retry, httptest.NewRequest(http.MethodPost, "/api/assetx/outbox/retry", strings.NewReader(`{}`)))
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"retried":1`) {
		t.Fatalf("retry status=%d body=%s", retry.Code, retry.Body.String())
	}
	flush := httptest.NewRecorder()
	mux.ServeHTTP(flush, httptest.NewRequest(http.MethodPost, "/api/assetx/outbox/flush", nil))
	if flush.Code != http.StatusOK || !strings.Contains(flush.Body.String(), `"delivered":1`) {
		t.Fatalf("flush status=%d body=%s", flush.Code, flush.Body.String())
	}
	stats, err = core.GetAssetXOutboxStats()
	if err != nil || stats.Delivered != 1 || stats.Dead != 0 {
		t.Fatalf("replayed stats=%+v err=%v", stats, err)
	}
}

func waitForOutboxStatus(t *testing.T, timeout time.Duration, predicate func(core.AssetXOutboxStats) bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		stats, err := core.GetAssetXOutboxStats()
		if err == nil && predicate(stats) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	stats, err := core.GetAssetXOutboxStats()
	t.Fatalf("timed out waiting for outbox status: stats=%+v err=%v", stats, err)
}
