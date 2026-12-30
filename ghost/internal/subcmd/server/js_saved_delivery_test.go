package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

func TestSavedJSDeliveryUsesSmallReferenceAndResumesAcknowledgedBatches(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Saved replay", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	result := &jscrawl.Result{}
	for i := 0; i < 300; i++ {
		result.Pages = append(result.Pages, &jscrawl.Page{URL: fmt.Sprintf("https://example.test/%d.js", i), Status: 200, ContentType: "application/javascript", HaEMatches: []hae.Match{{RuleKey: "fixture", Name: "fixture", MatchedValue: "first"}, {RuleKey: "fixture", Name: "fixture", MatchedValue: "second"}, {RuleKey: "fixture", Name: "fixture", MatchedValue: "third"}}})
	}
	payload, _ := json.Marshal(result)
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "saved", Seeds: `["https://example.test/"]`, Config: `{}`, Status: "done", Result: string(payload), SourceRunID: "parent"})
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	assets := jsAssetsForAssetX(result, observed)
	var firstURL string
	var calls int
	var receipts int
	var ruleCount int
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/rule-matches" {
			var request assetXRuleMatchesPayload
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			ruleCount += len(request.Matches)
			_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(request.Matches), Total: len(request.Matches)})
			return
		}
		var req hae.IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if len(req.Assets) > 0 {
			if firstURL == "" {
				firstURL = req.Assets[0].URL
			}
			calls++
		} else {
			receipts++
		}
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(req.Assets), Total: len(req.Assets)})
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "saved-js-fixture")
	request := hae.IngestRequest{Vendor: project.Name, Task: assetXTask(assetXJSRunExtID(run), run.Name, "", "done", len(assets), map[string]any{"entrypoint": "js-intel"}), Assets: assets}
	summary := srv.queueSavedJSDelivery(run, payload, request, observed)
	if !summary.Queued || summary.Error != "" {
		t.Fatalf("not durable: %+v", summary)
	}
	items, err := core.ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(items) != 1 {
		t.Fatal(err)
	}
	plain, err := srv.ruleRuntime.platform.OpenOutboxPayload(items[0].Kind, items[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) > 4096 || strings.Contains(string(plain), "application/javascript") {
		t.Fatal("full result copied into queue")
	}
	var saved savedJSDelivery
	if err = json.Unmarshal(plain, &saved); err != nil {
		t.Fatal(err)
	}
	// An already acknowledged prefix survives a restart and is not resent.
	saved.Offset = 100
	saved.Result = hae.IngestResult{Inserted: 100, Total: 100}
	if err = srv.deliverSavedJS(context.Background(), items[0], saved); err != nil {
		t.Fatal(err)
	}
	if firstURL != assets[100].URL || calls == 0 || receipts == 0 {
		t.Fatalf("resume prefix or receipt wrong: first=%s calls=%d receipts=%d", firstURL, calls, receipts)
	}
	if ruleCount != 900 {
		t.Fatalf("rule batches lost or duplicated page boundaries: %d", ruleCount)
	}
	saved.Checksum = "changed"
	if err = srv.deliverSavedJS(context.Background(), items[0], saved); err == nil {
		t.Fatal("changed saved result was silently replayed")
	}
}

func TestSavedFinalizationKeepsFailedObservations(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Failed observations", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "observations", Seeds: `[]`, Config: `{}`, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	for i, page := range []*jscrawl.Page{{URL: "https://example.test/good.js", Status: 200}, {URL: "https://example.test/failed.js", Err: "connection reset"}} {
		payload, _ := json.Marshal(jscrawl.PageCheckpoint{Page: page})
		if err = core.SaveProjectJSPageCheckpoint(project.ID, run.ID, fmt.Sprint(i), payload); err != nil {
			t.Fatal(err)
		}
	}
	flag := false
	resume, err := loadSavedJSObservations(project.ID, run.ID, &flag)
	if err != nil || len(resume.Pages) != 2 || resume.Pages[1].Err == "" {
		t.Fatalf("saved failure lost: %+v %v", resume, err)
	}
}

func TestSavedDeliveryProjectionAndCompactionKeepWireEvidence(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Projection fixture", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	result := &jscrawl.Result{Pages: []*jscrawl.Page{{URL: "https://example.test/app.js", Source: "js", Status: 200, ContentType: "application/javascript", BodySHA256: "fixture", Matches: []*jscrawl.Match{{Type: "endpoint", Rule: "fetch", Value: "/api/fixture"}}, HaEMatches: []hae.Match{{RuleKey: "fixture", Name: "fixture", MatchedValue: "/api/fixture"}}}}}
	jscrawl.FinalizeResult(result)
	payload, _ := json.Marshal(result)
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "projected", Seeds: `[]`, Config: `{}`, Result: string(payload), Status: "done"})
	if err != nil {
		t.Fatal(err)
	}
	projected, _, err := loadSavedJSForDelivery(project.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Unix(1000, 0).UTC()
	before, _ := json.Marshal(jsAssetsForAssetX(result, observed))
	after, _ := json.Marshal(jsAssetsForAssetX(projected, observed))
	if string(before) != string(after) {
		t.Fatal("projection changed asset payload")
	}
	before, _ = json.Marshal(reportMatchesForPage(projected.Pages[0], observed, nil))
	compactSavedJSForReports(projected)
	after, _ = json.Marshal(reportMatchesForPage(projected.Pages[0], observed, nil))
	if string(before) != string(after) {
		t.Fatal("compaction changed rule evidence")
	}
	if len(projected.Pages[0].Matches) != 0 || projected.Routes != nil {
		t.Fatal("unused analysis remains retained")
	}
}

func TestReconResumeReadsOnlyFieldsNeededForDiscovery(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Recon lightweight replay", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	result := &jscrawl.Result{Pages: []*jscrawl.Page{{URL: "https://example.test/app.js", Status: 200, BodySHA256: "stable", References: []string{"https://example.test/chunk.js"}, Matches: []*jscrawl.Match{{Type: "secret", Value: "redacted"}}, HaEMatches: []hae.Match{{RuleKey: "irrelevant", MatchedValue: "irrelevant"}}}}}
	payload, _ := json.Marshal(result)
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "recon", Seeds: `[]`, Config: `{}`, Result: string(payload), Status: "done"})
	if err != nil {
		t.Fatal(err)
	}
	execution, err := waitReconJSResult(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if execution.Run.Result != "" || len(execution.Result.Pages) != 1 || len(execution.Result.Pages[0].References) != 1 || execution.Result.Pages[0].BodySHA256 != "stable" || execution.Result.Pages[0].HaEMatches != nil || execution.Result.Pages[0].Matches != nil {
		t.Fatal("recon replay retained full analysis or lost discovery inputs")
	}
}
