package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

func TestCompletedCollectionResumesFinalizationWithoutTargetDispatch(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Recovered results", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	id := "saved-finalization-only"
	saved := searchReq{ProjectID: project.ID, Targets: []string{"owned.test", "other.test"}, Sources: []string{"completed-source"}, Timeout: 1}
	if err := core.SaveTaskCheckpoint(id, saved); err != nil {
		t.Fatal(err)
	}
	asset := &models.Asset{Host: "app.owned.test", Domain: "owned.test", Source: "saved"}
	if err := core.CompleteTaskCheckpointTarget(id, "owned.test", []*models.Asset{asset}); err != nil {
		t.Fatal(err)
	}
	if err := core.CompleteTaskCheckpointTarget(id, "other.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := core.FinishTaskCheckpoint(id, "done"); err != nil {
		t.Fatal(err)
	}
	srv := &server{cfg: &config.Config{}, store: newRunStore(5), dbReady: true, sources: map[string]source.Source{}, portscanJobs: map[string]*portscanJob{}}
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run?resume="+id, bytes.NewBufferString(`{}`)))
	if response.Code != http.StatusAccepted {
		t.Fatalf("completed collection must still restore finalization: status=%d body=%s", response.Code, response.Body.String())
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &started); err != nil || started.ID != id {
		t.Fatalf("resume lost the original task identity: %+v err=%v", started, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		entry, ok := srv.store.get(id)
		if !ok {
			t.Fatal("resumed run missing")
		}
		view := entry.snapshotJSON()
		if view.Status != "running" {
			if view.TargetIdx != 0 || view.Total != 0 || len(view.Assets) != 1 {
				t.Fatalf("completed targets were dispatched or saved results lost: target_index=%d total=%d assets=%d", view.TargetIdx, view.Total, len(view.Assets))
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("finalization did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	page, err := core.ListProjectSessions(project.ID, 1, 10)
	if err != nil || page.Total != 1 || page.Items[0].AssetCount != 1 {
		t.Fatalf("saved results were not persisted: page=%+v err=%v", page, err)
	}
}

func TestPartialSourceResultsSurviveRestartWithoutRequery(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Partial provider results", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	id := "partial-provider-targets"
	request := searchReq{ProjectID: project.ID, Targets: []string{"a.test", "b.test"}, Sources: []string{"already-attempted"}, Timeout: 1}
	if err = core.SaveTaskCheckpoint(id, request); err != nil {
		t.Fatal(err)
	}
	for _, target := range request.Targets {
		assets := []*models.Asset{{Host: target, Domain: target, Source: "saved-partial"}}
		if err = core.CompleteTaskCheckpointTargetWithWarning(id, target, assets, "fixture provider quota exhausted"); err != nil {
			t.Fatal(err)
		}
		if err = core.CompleteTaskCheckpointTargetWithWarning(id, target, assets, "fixture provider quota exhausted"); err != nil {
			t.Fatal(err)
		}
	}
	cp, err := core.LoadTaskCheckpoint(id)
	if err != nil || len(cp.Assets) != 2 || len(cp.DoneTargets) != 2 {
		t.Fatalf("partial observations lost or duplicated: %+v %v", cp, err)
	}
	srv := &server{cfg: &config.Config{}, store: newRunStore(5), dbReady: true, sources: map[string]source.Source{}, portscanJobs: map[string]*portscanJob{}}
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run?resume="+id, bytes.NewBufferString(`{}`)))
	if response.Code != http.StatusAccepted {
		t.Fatal(response.Body.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		entry, _ := srv.store.get(id)
		view := entry.snapshotJSON()
		if view.Status != "running" {
			if view.Status != "error" || view.TargetIdx != 0 || len(view.Assets) != 2 {
				t.Fatalf("recovery dropped partial data, retried completed targets or hid failure: %+v", view)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("partial source finalization did not finish")
}
