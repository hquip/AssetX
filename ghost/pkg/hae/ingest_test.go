package hae

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func intPointer(value int) *int { return &value }

func TestPlatformIngestBatchesAssetsAndPreservesTaskAndRelations(t *testing.T) {
	var mu sync.Mutex
	received := make([]IngestRequest, 0, 2)
	authorizations := make([]string, 0, 2)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, body)
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		mu.Unlock()
		call := calls.Add(1)
		result := IngestResult{Total: len(body.Assets), VendorID: 101, ScopeID: 202, TaskID: 303}
		if call == 1 {
			result.Inserted = len(body.Assets)
		} else {
			result.Updated = len(body.Assets)
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer server.Close()

	client, err := NewPlatformClient(New(), PlatformConfig{
		URL: server.URL, Token: "ingest-token", Source: "ghost",
		HTTPTimeout: 2 * time.Second, MatchBatch: 100, IngestBatch: 5000,
	})
	if err != nil {
		t.Fatal(err)
	}
	assets := make([]IngestAsset, 5001)
	for index := range assets {
		assets[index] = IngestAsset{Type: "subdomain", Host: "host.example.com"}
	}
	assets[0] = IngestAsset{
		Type: "web", Host: "app.example.com", Domain: "example.com", IP: "192.0.2.10",
		Port: 443, Protocol: "https", URL: "https://app.example.com/", Title: "Portal",
		StatusCode: 200, BodySize: 4096, Server: "nginx", Frameworks: []string{"React"},
		CNAME: "edge.example.net", Cert: map[string]any{"issuer": "Test CA"},
		Org: "Example Ltd", Country: "CN", Province: "Beijing", City: "Beijing",
		ASN: "AS64500", ICP: "京ICP备10000000号", Risk: "high", Tags: []string{"HSTS"},
		Source: "asset-source", Vendor: "Example SRC", VendorID: 11,
		Scope: "example.com", ScopeID: 22, TaskID: 33,
		FirstSeen: "2026-08-30T00:00:00Z", LastSeen: "2026-08-30T01:00:00Z",
		Extra: map[string]any{"collector": "ghost"}, Raw: map[string]any{"evidence": true},
	}
	zero := 0
	request := IngestRequest{
		Source: "spoofed", Vendor: "Batch Vendor", VendorID: 7, Scope: "example.com",
		Task: &IngestTask{
			ExtID: "ghost-task-1", Name: "Ghost collection", Targets: "example.com",
			Node: "local", Status: "running", Progress: &zero,
			Raw: map[string]any{"entrypoint": "test"},
		},
		Assets: assets,
	}
	result, err := client.Ingest(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 5000 || result.Updated != 1 || result.Skipped != 0 || result.Total != 5001 {
		t.Fatalf("unexpected aggregate: %+v", result)
	}
	if result.VendorID != 101 || result.ScopeID != 202 || result.TaskID != 303 {
		t.Fatalf("relation ids were not preserved: %+v", result)
	}
	if request.Task.Found != nil {
		t.Fatal("Ingest mutated the caller's task")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 || len(received[0].Assets) != 5000 || len(received[1].Assets) != 1 {
		t.Fatalf("unexpected batches: %d %+v", len(received), received)
	}
	for index, batch := range received {
		if batch.Source != "ghost" {
			t.Fatalf("batch %d source=%q", index, batch.Source)
		}
		if batch.Task == nil || batch.Task.ExtID != "ghost-task-1" || batch.Task.Found == nil || *batch.Task.Found != 5001 {
			t.Fatalf("batch %d task=%+v", index, batch.Task)
		}
		if batch.Task.Progress == nil || *batch.Task.Progress != 0 {
			t.Fatalf("batch %d lost explicit zero progress: %+v", index, batch.Task)
		}
		if batch.VendorID != 7 || batch.Scope != "example.com" {
			t.Fatalf("batch %d lost request relations: %+v", index, batch)
		}
	}
	if authorizations[0] != "Bearer ingest-token" || authorizations[1] != "Bearer ingest-token" {
		t.Fatalf("missing authentication: %+v", authorizations)
	}
	first := received[0].Assets[0]
	if first.VendorID != 11 || first.ScopeID != 22 || first.TaskID != 33 || first.CNAME != "edge.example.net" {
		t.Fatalf("asset relation fields were lost: %+v", first)
	}
	if first.Extra == nil || first.Raw == nil || first.Source != "asset-source" || len(first.Frameworks) != 1 {
		t.Fatalf("asset evidence fields were lost: %+v", first)
	}
}

func TestPlatformIngestSendsEmptyTaskBatch(t *testing.T) {
	var received IngestRequest
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewDecoder(r.Body).Decode(&received)
		_ = json.NewEncoder(w).Encode(IngestResult{Total: 0, TaskID: 44})
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{
		URL: server.URL, Token: "token", Source: "ghost", HTTPTimeout: time.Second,
	})
	request := IngestRequest{Task: &IngestTask{ExtID: "empty-task", Name: "Empty collection"}}
	result, err := client.Ingest(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || result.TaskID != 44 || result.Total != 0 {
		t.Fatalf("empty task was not persisted: calls=%d result=%+v", calls.Load(), result)
	}
	if received.Task == nil || received.Task.ExtID != "empty-task" || received.Task.Found == nil || *received.Task.Found != 0 {
		t.Fatalf("empty task payload=%+v", received)
	}
	if len(received.Assets) != 0 {
		t.Fatalf("empty task unexpectedly contained assets: %+v", received.Assets)
	}
}

type flakyIngestTransport struct {
	base  http.RoundTripper
	calls atomic.Int32
}

func (transport *flakyIngestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if transport.calls.Add(1) == 1 {
		return nil, errors.New("temporary network failure")
	}
	return transport.base.RoundTrip(request)
}

func TestPlatformIngestReusesNetworkRateLimitAndServerRetries(t *testing.T) {
	var serverCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch serverCalls.Add(1) {
		case 1:
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		case 2:
			http.Error(w, "temporary", http.StatusBadGateway)
		default:
			_ = json.NewEncoder(w).Encode(IngestResult{Inserted: 1, Total: 1, TaskID: 9})
		}
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{
		URL: server.URL, Token: "token", HTTPTimeout: 2 * time.Second,
	})
	transport := &flakyIngestTransport{base: http.DefaultTransport}
	client.http.Transport = transport
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := client.Ingest(ctx, IngestRequest{Assets: []IngestAsset{{Host: "retry.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 1 || result.Total != 1 || result.TaskID != 9 {
		t.Fatalf("unexpected retry result: %+v", result)
	}
	if transport.calls.Load() != 4 || serverCalls.Load() != 3 {
		t.Fatalf("retry counts transport=%d server=%d", transport.calls.Load(), serverCalls.Load())
	}
}

func TestPlatformIngestDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sink" {
			redirected.Add(1)
			_ = json.NewEncoder(w).Encode(IngestResult{Inserted: 1, Total: 1})
			return
		}
		http.Redirect(w, r, "/sink", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{
		URL: server.URL, Token: "token", HTTPTimeout: time.Second,
	})
	_, err := client.Ingest(context.Background(), IngestRequest{Assets: []IngestAsset{{Host: "redirect.example"}}})
	if err == nil {
		t.Fatal("expected redirect response error")
	}
	if redirected.Load() != 0 {
		t.Fatalf("ingest followed redirect %d times", redirected.Load())
	}
}

func TestPlatformIngestDisabledClientIsNoOp(t *testing.T) {
	client, err := NewPlatformClient(New(), PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	request := IngestRequest{VendorID: 77, Assets: []IngestAsset{{Host: "a.example"}, {Host: "b.example"}}}
	result, err := client.Ingest(context.Background(), request)
	if err != nil || result.Total != 2 || result.VendorID != 77 {
		t.Fatalf("disabled result=%+v err=%v", result, err)
	}
	var nilClient *PlatformClient
	result, err = nilClient.Ingest(context.Background(), request)
	if err != nil || result.Total != 2 || result.VendorID != 77 {
		t.Fatalf("nil client result=%+v err=%v", result, err)
	}
}

func TestIngestJSONOmitsEmptyOptionalFields(t *testing.T) {
	encoded, err := json.Marshal(IngestAsset{})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != "{}" {
		t.Fatalf("empty asset encoded as %s", encoded)
	}
	progress := 0
	encoded, err = json.Marshal(IngestTask{Progress: &progress, Found: intPointer(0)})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"progress":0,"found":0}` {
		t.Fatalf("explicit zero task fields encoded as %s", encoded)
	}
}

func TestPlatformIngestBoundsMetadataWithoutMutatingOriginal(t *testing.T) {
	var received IngestRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(IngestResult{TaskID: 42})
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "test-token"})
	originalRaw := map[string]any{"notes": "retained"}
	request := IngestRequest{Task: &IngestTask{
		ExtID: strings.Repeat("e", 300), Name: strings.Repeat("\U0001f600", 200),
		Targets: strings.Repeat("target.example,", 1200), Node: strings.Repeat("n", 200),
		Raw: originalRaw,
	}}
	originalTargets := request.Task.Targets
	if _, err := client.Ingest(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if len(received.Task.ExtID) != 256 || len([]rune(received.Task.Name)) != 128 || len(received.Task.Targets) != 8192 || len(received.Task.Node) != 128 {
		t.Fatal("display metadata did not match receiver limits")
	}
	raw := received.Task.Raw.(map[string]any)
	full := raw["reporter_full_fields"].(map[string]any)
	if full["targets"] != originalTargets || raw["notes"] != "retained" {
		t.Fatal("full metadata was lost")
	}
	if request.Task.Targets != originalTargets || len(originalRaw) != 1 || request.Task.Found != nil {
		t.Fatal("caller metadata was mutated")
	}
}

func TestPlatformIngestUsesConfiguredSmallBatches(t *testing.T) {
	sizes := []int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		sizes = append(sizes, len(request.Assets))
		if request.Task == nil || *request.Task.Found != 501 {
			t.Error("total result count was not preserved across batches")
		}
		_ = json.NewEncoder(w).Encode(IngestResult{Inserted: len(request.Assets), Total: len(request.Assets)})
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "test-token", IngestBatch: 250})
	assets := make([]IngestAsset, 501)
	result, err := client.Ingest(context.Background(), IngestRequest{Task: &IngestTask{Name: "saved-data test"}, Assets: assets})
	if err != nil || result.Inserted != 501 || result.Total != 501 {
		t.Fatalf("bounded batching failed: result=%+v err=%v", result, err)
	}
	if len(sizes) != 3 || sizes[0] != 250 || sizes[1] != 250 || sizes[2] != 1 {
		t.Fatalf("unexpected batches: %v", sizes)
	}
}

func TestBoundedIngestTaskKeepsLongIDsDistinct(t *testing.T) {
	prefix := strings.Repeat("common-prefix", 30)
	a := boundedIngestTask(IngestTask{ExtID: prefix + "a"})
	b := boundedIngestTask(IngestTask{ExtID: prefix + "b"})
	if a.ExtID == b.ExtID || len(a.ExtID) > 256 || len(b.ExtID) > 256 {
		t.Fatal("bounded external IDs must retain distinct task identity")
	}
}

func TestPlatformIngestConfirmsDeliveryDespiteCollectionWarnings(t *testing.T) {
	var received []IngestRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		received = append(received, body)
		result := IngestResult{TaskID: 12, Total: len(body.Assets), Inserted: len(body.Assets)}
		if len(body.Assets) == 1 {
			result.Inserted, result.Skipped = 0, 1
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "test-token", Source: "ghost", IngestBatch: 2})
	original := map[string]any{"execution_error": "source quota exhausted", "execution_status": "error"}
	request := IngestRequest{
		Task:   &IngestTask{ExtID: "warning-task", Name: "Saved results", Status: "failed", Raw: original},
		Assets: []IngestAsset{{Host: "one.example"}, {Host: "two.example"}, {Host: "static.example"}},
	}
	result, err := client.Ingest(context.Background(), request)
	if err != nil || result.Inserted != 2 || result.Skipped != 1 || result.Total != 3 || result.TaskID != 12 {
		t.Fatalf("delivery failed: result=%+v err=%v", result, err)
	}
	if len(received) != 3 || len(received[2].Assets) != 0 {
		t.Fatalf("expected two data batches and a metadata receipt, got %d requests", len(received))
	}
	for i, body := range received {
		raw := body.Task.Raw.(map[string]any)
		if body.Task.Status != "failed" || raw["execution_error"] != "source quota exhausted" {
			t.Fatal("collection status or warning was overwritten")
		}
		want := "pending"
		if i == 2 {
			want = "delivered"
			if raw["delivery_accepted"] != float64(2) || raw["delivery_skipped"] != float64(1) || raw["delivery_expected"] != float64(3) {
				t.Fatalf("incorrect receipt counts: %+v", raw)
			}
		}
		if raw["delivery_status"] != want {
			t.Fatalf("request %d status=%v, want %s", i, raw["delivery_status"], want)
		}
	}
	if len(original) != 2 || request.Task.Found != nil {
		t.Fatal("caller task was mutated")
	}
}

func TestPlatformIngestNeverConfirmsIncompleteDelivery(t *testing.T) {
	var received []IngestRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		received = append(received, body)
		if len(received) == 2 {
			http.Error(w, "rejected batch", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(IngestResult{TaskID: 13, Inserted: len(body.Assets), Total: len(body.Assets)})
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "test-token", IngestBatch: 2})
	_, err := client.Ingest(context.Background(), IngestRequest{
		Task:   &IngestTask{ExtID: "incomplete-task", Name: "Incomplete", Status: "done"},
		Assets: []IngestAsset{{Host: "one.example"}, {Host: "two.example"}, {Host: "three.example"}},
	})
	if err == nil || len(received) != 2 {
		t.Fatalf("expected second batch failure: requests=%d err=%v", len(received), err)
	}
	for _, body := range received {
		if body.Task.Raw.(map[string]any)["delivery_status"] != "pending" {
			t.Fatal("incomplete result set was marked delivered")
		}
	}
}

func TestPlatformIngestReceiptReportsRejectedAssets(t *testing.T) {
	var receipt IngestRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		result := IngestResult{TaskID: 14}
		if len(body.Assets) > 0 {
			result.Rejected = len(body.Assets)
		} else {
			receipt = body
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "test-token"})
	result, err := client.Ingest(context.Background(), IngestRequest{
		Task:   &IngestTask{ExtID: "rejected-task", Name: "Rejected", Status: "done"},
		Assets: []IngestAsset{{Host: "invalid.example"}},
	})
	if err != nil || result.Rejected != 1 || receipt.Task == nil {
		t.Fatalf("missing rejection receipt: result=%+v err=%v", result, err)
	}
	raw := receipt.Task.Raw.(map[string]any)
	if raw["delivery_status"] != "partial" || raw["delivery_rejected"] != float64(1) {
		t.Fatalf("rejected data was marked complete: %+v", raw)
	}
}

func TestPlatformIngestFinalReceiptMustBeAcknowledged(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		calls.Add(1)
		if len(body.Assets) == 0 {
			http.Error(w, "receipt rejected", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(IngestResult{TaskID: 15, Inserted: len(body.Assets), Total: len(body.Assets)})
	}))
	defer server.Close()
	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "test-token"})
	result, err := client.Ingest(context.Background(), IngestRequest{
		Task:   &IngestTask{ExtID: "unconfirmed-task", Name: "Unconfirmed", Status: "done"},
		Assets: []IngestAsset{{Host: "saved.example"}},
	})
	if err == nil || result.Inserted != 1 || calls.Load() != 2 {
		t.Fatalf("unacknowledged receipt must fail: result=%+v calls=%d err=%v", result, calls.Load(), err)
	}
}
