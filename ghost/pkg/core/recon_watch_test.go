package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReconWatchDefaultsDisabledAndClaimsOnce(t *testing.T) {
	newCheckpointTestDB(t)
	project, err := CreateProject("watch fixture", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := GetReconWatch(project.ID)
	if err != nil || plan.Enabled {
		t.Fatalf("watch default: %+v %v", plan, err)
	}
	plan, err = SaveReconWatch(ReconWatch{ProjectID: project.ID, Enabled: true, IntervalMinutes: 60, Settings: json.RawMessage(`{"auto_js":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if due, _ := DueReconWatches(time.Now()); len(due) != 0 {
		t.Fatal("enabling a watch launched an immediate task")
	}
	now := time.Unix(plan.NextRunAt+1, 0)
	claimed, err := ClaimReconWatch(plan, now)
	if err != nil || !claimed {
		t.Fatal("watch could not be claimed")
	}
	claimed, err = ClaimReconWatch(plan, now)
	if err != nil || claimed {
		t.Fatal("watch was dispatched twice")
	}
	plan.Enabled = false
	if _, err = SaveReconWatch(plan); err != nil {
		t.Fatal(err)
	}
	if due, _ := DueReconWatches(now.Add(2 * time.Hour)); len(due) != 0 {
		t.Fatal("disabled watch remained scheduled")
	}
}
