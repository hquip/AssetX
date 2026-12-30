package hae

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIngestResumeSendsOnlyRemainingBatchesAndFullReceipt(t *testing.T) {
	var bodies []IngestRequest
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		_ = json.NewEncoder(w).Encode(IngestResult{Updated: len(body.Assets), Total: len(body.Assets), TaskID: 12})
	}))
	defer endpoint.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: endpoint.URL, Token: "fixture", IngestBatch: 1})
	request := IngestRequest{Task: &IngestTask{ExtID: "resume", Name: "Saved", Status: "failed"}, Assets: []IngestAsset{{Host: "a.example"}, {Host: "b.example"}, {Host: "c.example"}}}
	var offset int
	var acknowledged IngestResult
	_, err := client.IngestWithProgress(context.Background(), request, 0, IngestResult{}, func(next int, result IngestResult) error {
		offset, acknowledged = next, result
		return errors.New("simulate process stopping after saved acknowledgment")
	})
	if err == nil || offset != 1 || len(bodies) != 1 {
		t.Fatalf("missing interrupted cursor: offset=%d bodies=%d err=%v", offset, len(bodies), err)
	}
	result, err := client.IngestWithProgress(context.Background(), request, offset, acknowledged, nil)
	if err != nil || result.Updated != 3 || len(bodies) != 4 {
		t.Fatalf("resume mismatch: %+v bodies=%d err=%v", result, len(bodies), err)
	}
	if bodies[1].Assets[0].Host != "b.example" || bodies[2].Assets[0].Host != "c.example" {
		t.Fatal("acknowledged batch was resent")
	}
	raw := bodies[3].Task.Raw.(map[string]any)
	if raw["delivery_status"] != "delivered" || raw["delivery_expected"] != float64(3) || raw["delivery_accepted"] != float64(3) {
		t.Fatalf("receipt lost full-set counters: %+v", raw)
	}
	if _, err := client.IngestWithProgress(context.Background(), request, 2, IngestResult{}, nil); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

func TestIngestResumeRetriesOnlyTheFinalReceipt(t *testing.T) {
	var body IngestRequest
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(IngestResult{TaskID: 42})
	}))
	defer endpoint.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: endpoint.URL, Token: "fixture"})
	result, err := client.IngestWithProgress(context.Background(), IngestRequest{Task: &IngestTask{ExtID: "receipt", Name: "Saved", Status: "done"}, Assets: []IngestAsset{{Host: "a.example"}}}, 1, IngestResult{Inserted: 1, Total: 1, TaskID: 42}, nil)
	if err != nil || result.Inserted != 1 || len(body.Assets) != 0 {
		t.Fatalf("receipt-only resume: %+v %v", result, err)
	}
	if body.Task.Raw.(map[string]any)["delivery_expected"] != float64(1) {
		t.Fatal("empty retry erased original expected count")
	}
}
