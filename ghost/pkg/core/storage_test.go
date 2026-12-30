package core

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

// TestStorageRoundTrip exercises the SQLite-backed session store end to end.
//
// It also guards against the CGO_ENABLED=0 regression: the pure-Go driver must
// be able to create the schema and run queries in release binaries (which are
// built without cgo), not just in cgo-enabled CI.
func TestStorageRoundTrip(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	checkpointAsset := (&models.Asset{}).WithDomain("checkpoint.example.com")
	if err := SaveTaskCheckpoint("task-1", map[string]any{"target": "example.com"}); err != nil {
		t.Fatalf("SaveTaskCheckpoint: %v", err)
	}
	if err := UpdateTaskCheckpointSource("task-1", "source-a", CheckpointSourceState{Status: "success", Count: 1}, []*models.Asset{checkpointAsset}); err != nil {
		t.Fatalf("UpdateTaskCheckpointSource: %v", err)
	}
	cp, err := LoadTaskCheckpoint("task-1")
	if err != nil || cp.SourceStates["source-a"].Status != "success" || len(cp.Assets) != 1 {
		t.Fatalf("checkpoint round trip: err=%v cp=%+v", err, cp)
	}
	stageAsset := (&models.Asset{}).WithDomain("example.com").WithSource("dnsrecord")
	if err := UpdateTaskCheckpointStage("task-1", "active:dnsrecord:example.com", CheckpointSourceState{
		Status: "success", Target: "example.com", Fingerprint: "fp-1", Count: 1,
		Completed: 1, Total: 2, Progress: json.RawMessage(`{"completed_keys":["tcp|192.0.2.1|443"]}`),
	}, []*models.Asset{stageAsset}); err != nil {
		t.Fatalf("UpdateTaskCheckpointStage: %v", err)
	}
	cp, err = LoadTaskCheckpoint("task-1")
	if err != nil || cp.StageStates["active:dnsrecord:example.com"].Fingerprint != "fp-1" || cp.StageStates["active:dnsrecord:example.com"].Completed != 1 || len(cp.StageStates["active:dnsrecord:example.com"].Progress) == 0 || len(cp.StageAssets["active:dnsrecord:example.com"]) != 1 {
		t.Fatalf("stage checkpoint round trip: err=%v cp=%+v", err, cp)
	}
	replacement := (&models.Asset{}).WithDomain("replacement.example.com").WithSource("dnsrecord")
	if err := UpdateTaskCheckpointStage("task-1", "active:dnsrecord:example.com", CheckpointSourceState{
		Status: "success", Target: "example.com", Fingerprint: "fp-2", Count: 1,
	}, []*models.Asset{replacement}); err != nil {
		t.Fatalf("UpdateTaskCheckpointStage replacement: %v", err)
	}
	cp, err = LoadTaskCheckpoint("task-1")
	if err != nil || len(cp.StageAssets["active:dnsrecord:example.com"]) != 1 || len(cp.Assets) != 2 || cp.Assets[1].Domain != "replacement.example.com" {
		t.Fatalf("stage replacement grew or kept stale assets: err=%v assets=%+v stage=%+v", err, cp.Assets, cp.StageAssets)
	}
	if err := FinishTaskCheckpoint("task-1", "done"); err != nil {
		t.Fatalf("FinishTaskCheckpoint: %v", err)
	}

	deduped := []*models.Asset{
		(&models.Asset{}).WithDomain("a.example.com"),
		(&models.Asset{}).WithDomain("b.example.com"),
	}
	raw := []*models.Asset{
		(&models.Asset{}).WithDomain("a.example.com"),
		(&models.Asset{}).WithDomain("a.example.com"),
		(&models.Asset{}).WithDomain("b.example.com"),
	}

	id, err := SaveSessionWithRaw("run1", "domain=example.com", "example.com", deduped, raw, map[string]any{"k": "v"})
	if err != nil {
		t.Fatalf("SaveSessionWithRaw: %v", err)
	}
	if id <= 0 {
		t.Fatalf("expected positive session id, got %d", id)
	}

	sessions, err := ListSessions()
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}
	s := sessions[0]
	if s.Name != "run1" || s.AssetCount != len(deduped) {
		t.Fatalf("unexpected session: %+v", s)
	}
	// created_at is stored as RFC3339 TEXT and scanned into time.Time; the
	// pure-Go driver must parse it back rather than yield the zero value.
	if s.CreatedAt.IsZero() {
		t.Fatalf("expected non-zero CreatedAt, got zero")
	}

	got, err := LoadSession(id)
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if len(got) != len(deduped) {
		t.Fatalf("expected %d deduped assets, got %d", len(deduped), len(got))
	}

	gotRaw, err := LoadSessionRaw(id)
	if err != nil {
		t.Fatalf("LoadSessionRaw: %v", err)
	}
	if len(gotRaw) != len(raw) {
		t.Fatalf("expected %d raw assets, got %d", len(raw), len(gotRaw))
	}

	if err := UpdateSessionNotes(id, "scoped for HW"); err != nil {
		t.Fatalf("UpdateSessionNotes: %v", err)
	}
	sessions, err = ListSessions()
	if err != nil {
		t.Fatalf("ListSessions after notes: %v", err)
	}
	if sessions[0].Notes != "scoped for HW" {
		t.Fatalf("notes not persisted, got %q", sessions[0].Notes)
	}

	if err := DeleteSession(id); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	sessions, err = ListSessions()
	if err != nil {
		t.Fatalf("ListSessions after delete: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 sessions after delete, got %d", len(sessions))
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("open db after delete: %v", err)
	}
	defer db.Close()
	var orphaned int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE session_id = ?`, id).Scan(&orphaned); err != nil {
		t.Fatalf("count deleted session assets: %v", err)
	}
	if orphaned != 0 {
		t.Fatalf("delete left %d orphaned asset rows", orphaned)
	}
}
