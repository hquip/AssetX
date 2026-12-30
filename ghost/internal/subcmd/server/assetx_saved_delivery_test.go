package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestSavedSessionOutboxReferencesAssetsAndResumes(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	endpoint := &assetXOutboxEndpoint{}
	httpServer := httptest.NewServer(endpoint)
	defer httpServer.Close()
	srv := newAssetXOutboxTestServer(t, httpServer.URL, outboxTestToken)
	assets := []*models.Asset{{Host: "saved.example", URL: "https://saved.example/", Raw: map[string]string{"evidence": strings.Repeat("x", 200000)}}}
	sessionID, err := core.SaveSession("Saved", "", "saved.example", assets, map[string]any{"run_id": "saved-run"})
	if err != nil {
		t.Fatal(err)
	}
	request := hae.IngestRequest{Task: &hae.IngestTask{ExtID: "saved-run", Name: "Saved", Status: "done"}, Assets: ghostAssetsForAssetX(assets, time.Now())}
	summary := srv.ingestAssetX(request, sessionID)
	if !summary.Queued || summary.OutboxID == 0 {
		t.Fatalf("failed delivery not durable: %+v", summary)
	}
	items, err := core.ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(items) != 1 {
		t.Fatalf("claim: %+v %v", items, err)
	}
	plaintext, err := srv.ruleRuntime.platform.OpenOutboxPayload(items[0].Kind, items[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(plaintext) > 4000 || strings.Contains(string(plaintext), "evidence") {
		t.Fatalf("outbox duplicated saved data: %d bytes", len(plaintext))
	}
	var saved assetXSavedSessionPayload
	if err := json.Unmarshal(plaintext, &saved); err != nil || saved.SavedSessionID != sessionID || saved.Expected != 1 {
		t.Fatalf("invalid reference: %+v %v", saved, err)
	}
	endpoint.mode.Store(2)
	if err := srv.deliverAssetXOutboxItem(context.Background(), items[0]); err != nil {
		t.Fatal(err)
	}
	// The same reference is now at the final receipt. A repeat must not resend assets.
	store, err := sql.Open("sqlite", core.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var updatedPayload []byte
	if err := store.QueryRow("SELECT payload FROM assetx_outbox WHERE id=?", items[0].ID).Scan(&updatedPayload); err != nil {
		t.Fatal(err)
	}
	updatedPlaintext, err := srv.ruleRuntime.platform.OpenOutboxPayload(items[0].Kind, updatedPayload)
	if err != nil {
		t.Fatal(err)
	}
	var updatedReference assetXSavedSessionPayload
	if err := json.Unmarshal(updatedPlaintext, &updatedReference); err != nil || updatedReference.Offset != 1 || updatedReference.Result.Inserted != 1 {
		t.Fatalf("acknowledged cursor was not persisted: %+v %v", updatedReference, err)
	}
	items[0].Payload = updatedPayload
	if err := srv.deliverAssetXOutboxItem(context.Background(), items[0]); err != nil {
		t.Fatal(err)
	}
	endpoint.mu.Lock()
	if len(endpoint.delivered) != 3 {
		t.Fatalf("resume resent acknowledged assets: %d requests", len(endpoint.delivered))
	}
	var repeatedReceipt hae.IngestRequest
	_ = json.Unmarshal(endpoint.delivered[2], &repeatedReceipt)
	endpoint.mu.Unlock()
	if len(repeatedReceipt.Assets) != 0 {
		t.Fatal("receipt-only retry sent assets")
	}
	loaded, err := core.LoadSession(sessionID)
	if err != nil || len(loaded) != 1 {
		t.Fatal("saved session was lost")
	}
	if err := core.DeleteSession(sessionID); err != nil {
		t.Fatal(err)
	}
	if err := srv.deliverAssetXOutboxItem(context.Background(), items[0]); err == nil {
		t.Fatal("missing session falsely marked delivered")
	}
}

func TestRuleReportBudgetScalesBeyondThirtySeconds(t *testing.T) {
	t.Setenv("ASSETX_MATCH_BATCH", "500")
	if assetXRuleReportTimeout(21552) < time.Hour {
		t.Fatal("large rule report still has a short whole-job timeout")
	}
	if assetXRuleReportTimeout(100000000) != 6*time.Hour {
		t.Fatal("rule report budget is not bounded")
	}
}
