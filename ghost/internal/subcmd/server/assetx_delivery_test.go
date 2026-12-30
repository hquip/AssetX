package server

import (
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"strconv"
)

func TestAssetXDeliveryBudgetAndIndependentJSIDs(t *testing.T) {
	t.Setenv("ASSETX_INGEST_BATCH", "250")
	if assetXDeliveryTimeout(0) != 4*time.Minute {
		t.Fatal("empty metadata delivery should keep its short budget")
	}
	if assetXDeliveryTimeout(312901) <= time.Hour {
		t.Fatal("large saved delivery must allow all bounded batches")
	}
	if assetXDeliveryTimeout(100000000) != 6*time.Hour {
		t.Fatal("delivery budget must remain bounded")
	}
	a := assetXJSRunExtID(core.ProjectJSRun{ID: 2, SourceRunID: "old-parent"})
	b := assetXJSRunExtID(core.ProjectJSRun{ID: 2, SourceRunID: "new-parent"})
	if a == b || a != assetXJSRunExtID(core.ProjectJSRun{ID: 2, SourceRunID: "old-parent"}) {
		t.Fatal("independent stable child tasks must not overwrite each other")
	}
	t.Setenv("GHOST_NODE_ID", "old-node")
	a = assetXJSRunExtID(core.ProjectJSRun{ID: 2})
	t.Setenv("GHOST_NODE_ID", "new-node")
	b = assetXJSRunExtID(core.ProjectJSRun{ID: 2})
	if a == b {
		t.Fatal("manual child tasks in independent nodes must remain distinct")
	}
}

func TestAssetXLegacyJSReplayResolvesItsOwnParent(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("Saved metadata", "company", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "Saved child", Seeds: "[]", Config: "{}", Status: "done", SourceRunID: "old-parent"})
	if err != nil {
		t.Fatal(err)
	}
	request := hae.IngestRequest{Task: &hae.IngestTask{ExtID: "ghost-js-" + strconv.Itoa(run.ID), Raw: map[string]any{"entrypoint": "js-intel", "ghost_project_id": float64(project.ID)}}}
	if err := canonicalizeAssetXJSRequest(&request); err != nil {
		t.Fatal(err)
	}
	if request.Task.ExtID != assetXJSRunExtID(run) {
		t.Fatal("legacy snapshot was not mapped to its own stable identity")
	}
	wrong := hae.IngestRequest{Task: &hae.IngestTask{ExtID: "ghost-js-" + strconv.Itoa(run.ID), Raw: map[string]any{"entrypoint": "js-intel", "ghost_project_id": float64(project.ID + 1)}}}
	if canonicalizeAssetXJSRequest(&wrong) == nil {
		t.Fatal("a mismatched project must not resolve another project's saved run")
	}
}
