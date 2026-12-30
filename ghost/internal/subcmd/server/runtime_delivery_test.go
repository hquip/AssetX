package server

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDirectReconExecutionRespectsProjectWorkerSlot(t *testing.T) {
	srv, _ := setupJSIntelTestServer(t)
	project, err := core.CreateProject("Direct recon slot", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "ok") }))
	defer site.Close()
	body := jsIntelRunRequest{ProjectID: project.ID, Name: "slot", jscrawlReq: jscrawlReq{Seeds: []string{site.URL}, Concurrency: 1, TimeoutSec: 1}}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "slot", Seeds: prepared.seedsJSON, Config: prepared.storedConfig, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	release, err := srv.acquireJSIntelWorker(context.Background(), project.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err = srv.executeJSIntelRun(ctx, run, prepared); err == nil {
		t.Fatal("direct execution bypassed slot")
	}
	if hits.Load() != 0 {
		t.Fatal("target fetched while another project worker owned slot")
	}
}

func TestCheckpointAssetsSurviveRunCompletionAndDoNotDowngradeTask(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Checkpoint delivery", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	body := jsIntelRunRequest{ProjectID: project.ID, Name: "incremental", jscrawlReq: jscrawlReq{Seeds: []string{"https://example.test/app.js"}, Concurrency: 1}}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		t.Fatal(err)
	}
	run, created, err := core.SaveProjectJSTriggeredRun(core.ProjectJSRun{ProjectID: project.ID, Name: "incremental", Seeds: prepared.seedsJSON, Config: prepared.storedConfig, Status: "running", Trigger: "auto_recon", SourceRunID: "parent", BatchIndex: 1})
	if err != nil || !created {
		t.Fatal(err)
	}
	duplicate, created, err := core.SaveProjectJSTriggeredRun(core.ProjectJSRun{ProjectID: project.ID, Name: "incremental", Seeds: prepared.seedsJSON, Config: prepared.storedConfig, Status: "running", Trigger: "auto_recon", SourceRunID: "parent", BatchIndex: 1})
	if err != nil || created || duplicate.ID != run.ID {
		t.Fatal("resumed round duplicated child")
	}
	checkpoint := []byte(`{"page":{"url":"https://example.test/app.js","status":200,"content_type":"application/javascript","matches":[{"type":"endpoint","rule":"fetch","value":"/api/useful"}]}}`)
	if err = core.SaveProjectJSPageCheckpoint(project.ID, run.ID, "https://example.test/app.js", checkpoint); err != nil {
		t.Fatal(err)
	}
	var received atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request hae.IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if request.Task != nil {
			t.Error("late partial batch can downgrade completed task")
		}
		received.Add(int32(len(request.Assets)))
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(request.Assets), Total: len(request.Assets)})
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "incremental-fixture")
	more, err := srv.stageJSCheckpointBatch(run, prepared)
	if err != nil || !more {
		t.Fatalf("stage %v %v", more, err)
	}
	more, err = srv.stageJSCheckpointBatch(run, prepared)
	if err != nil || more {
		t.Fatal("same checkpoints queued twice")
	}
	if _, err = core.CompleteProjectJSRun(project.ID, run.ID, "done", "", []byte(`{"pages":[]}`), core.ProjectJSStructuredResult{}); err != nil {
		t.Fatal(err)
	}
	items, err := core.ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(items) != 1 {
		t.Fatalf("claim %v %v", items, err)
	}
	if err = srv.deliverAssetXOutboxItem(context.Background(), items[0]); err != nil {
		t.Fatal(err)
	}
	if received.Load() < 1 {
		t.Fatal("completed checkpoint cleanup lost queued assets")
	}
}
