package hae

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPlatformReportBatchesByEncodedBytes(t *testing.T) {
	var calls, received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRuleReportBatchBytes+1))
		if err != nil || len(body) > maxRuleReportBatchBytes {
			t.Error("report request exceeded byte limit", err)
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		var request struct {
			Matches []ReportMatch `json:"matches"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			t.Error(err)
			return
		}
		calls.Add(1)
		received.Add(int32(len(request.Matches)))
		_ = json.NewEncoder(w).Encode(ReportResult{Inserted: len(request.Matches), Total: len(request.Matches)})
	}))
	defer server.Close()
	client, err := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "fixture", Source: "ghost", HTTPTimeout: 30 * time.Second, MatchBatch: 500})
	if err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("x", 10<<20)
	quoted := strings.Repeat("\"", 10<<20)
	matches := []ReportMatch{{MatchedValue: value}, {MatchedValue: value}, {MatchedValue: quoted}}
	result, err := client.Report(context.Background(), matches)
	if err != nil || result.Inserted != 3 || calls.Load() != 3 || received.Load() != 3 {
		t.Fatalf("report result=%+v calls=%d received=%d err=%v", result, calls.Load(), received.Load(), err)
	}
	if matches[2].MatchedValue != quoted {
		t.Fatal("transport modified the original evidence")
	}
}
