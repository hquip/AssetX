package hae

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSNoiseSkippedWithExplicitReceiptAndResume(t *testing.T) {
	badHost := strings.Repeat("a", 534)
	bad := IngestAsset{Type: "web", URL: "https://" + badHost + "/app.js", Host: badHost, Domain: badHost, Scope: badHost, Extra: map[string]any{"collector": "ghost-jscrawl"}}
	good := IngestAsset{Type: "web", URL: "https://example.test/app.js", Extra: map[string]any{"collector": "ghost-jscrawl"}}
	var final map[string]any
	var received int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		for _, asset := range request.Assets {
			if asset.URL != good.URL {
				t.Error("invalid hostname reached receiver")
			}
		}
		received += len(request.Assets)
		if request.Task != nil {
			if raw, ok := request.Task.Raw.(map[string]any); ok && raw["delivery_status"] == "delivered" {
				final = raw
			}
		}
		_ = json.NewEncoder(w).Encode(IngestResult{Inserted: len(request.Assets), Total: len(request.Assets)})
	}))
	defer server.Close()
	client, err := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "fixture", Source: "ghost", IngestBatch: 1})
	if err != nil {
		t.Fatal(err)
	}
	request := IngestRequest{Task: &IngestTask{ExtID: "noise", Status: "done"}, Assets: []IngestAsset{good, bad}}
	result, err := client.Ingest(context.Background(), request)
	if err != nil || result.Inserted != 1 || result.Skipped != 1 || result.Rejected != 0 || received != 1 {
		t.Fatalf("noise result=%+v received=%d err=%v", result, received, err)
	}
	if final["collector_noise_skipped"] != float64(1) || final["delivery_skipped"] != float64(1) || final["delivery_accepted"] != float64(1) || final["collector_evidence_preserved"] != true {
		t.Fatal("receipt lost the noise classification")
	}
	var persisted IngestResult
	result, err = client.IngestWithProgress(context.Background(), request, 2, IngestResult{Inserted: 1, Rejected: 1, Total: 2}, func(_ int, ack IngestResult) error { persisted = ack; return nil })
	if err != nil || result.Rejected != 0 || persisted.Skipped != 1 || result.Skipped != 1 {
		t.Fatalf("resume failed: %+v persisted=%+v err=%v", result, persisted, err)
	}
	if request.Assets[1].URL != bad.URL {
		t.Fatal("original evidence changed")
	}
	ordinary := bad
	ordinary.Extra = nil
	if invalidJSAssetHostname(ordinary) {
		t.Fatal("non-JS record was silently reclassified")
	}
	boundary := good
	boundary.URL = "https://" + strings.Repeat("a", 63) + ".test/app.js"
	if invalidJSAssetHostname(boundary) {
		t.Fatal("valid 63-byte DNS label was filtered")
	}
	boundary.URL = "https://" + strings.Repeat("a", 64) + ".test/app.js"
	if !invalidJSAssetHostname(boundary) {
		t.Fatal("impossible 64-byte DNS label was retained")
	}
	boundary.URL = "https://" + strings.Repeat("界", 23) + ".test/app.js"
	if invalidJSAssetHostname(boundary) {
		t.Fatal("valid internationalized hostname was filtered using UTF-8 length")
	}
}
