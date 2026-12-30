// Replay a saved Ghost session without rerunning any collection source.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/hquip/agent_ai/pkg/assetx"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

type cursor struct {
	RunID     string           `json:"run_id"`
	SessionID int              `json:"session_id"`
	Expected  int              `json:"expected"`
	Offset    int              `json:"offset"`
	Result    hae.IngestResult `json:"result"`
	Complete  bool             `json:"complete"`
}

func main() {
	if err := replay(); err != nil {
		log.Fatal(err)
	}
}

func replay() error {
	sessionID := flag.Int("session", 0, "saved session ID")
	stateFile := flag.String("state", "", "small JSON delivery cursor")
	dry := flag.Bool("dry-run", false, "inspect without sending")
	flag.Parse()
	if *sessionID <= 0 || *stateFile == "" {
		return fmt.Errorf("session and state are required")
	}
	db, err := sql.Open("sqlite", core.DBPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	var name, targets, metaText, vendor string
	if err := db.QueryRow(`SELECT s.name,s.targets,s.meta,coalesce(p.name,'') FROM sessions s LEFT JOIN projects p ON p.id=s.project_id WHERE s.id=?`, *sessionID).Scan(&name, &targets, &metaText, &vendor); err != nil {
		return err
	}
	meta := map[string]any{}
	if err := json.Unmarshal([]byte(metaText), &meta); err != nil {
		return err
	}
	runID, _ := meta["run_id"].(string)
	if runID == "" {
		return fmt.Errorf("saved session has no stable run ID")
	}
	assets, err := core.LoadSession(*sessionID)
	if err != nil {
		return err
	}
	observed, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(meta["finished_at"]))
	if observed.IsZero() {
		return fmt.Errorf("missing saved finish timestamp")
	}
	converted := assetx.FromAssets(assets, observed)
	state := cursor{RunID: runID, SessionID: *sessionID, Expected: len(converted)}
	if data, err := os.ReadFile(*stateFile); err == nil {
		if err = json.Unmarshal(data, &state); err != nil {
			return err
		}
		if state.RunID != runID || state.SessionID != *sessionID || state.Expected != len(converted) {
			return fmt.Errorf("resume cursor belongs to another saved result")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if *dry {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"run_id": runID, "session_id": *sessionID, "saved_assets": len(assets), "expected": len(converted), "resume_offset": state.Offset, "collection_started": false})
	}
	if state.Complete {
		return json.NewEncoder(os.Stdout).Encode(state)
	}
	progress, found := 100, len(assets)
	status := "done"
	if meta["status"] != "done" {
		status = "failed"
	}
	request := hae.IngestRequest{Vendor: vendor, Task: &hae.IngestTask{ExtID: runID, Name: name, Targets: targets, Node: "ghost-server", Status: status, Progress: &progress, Found: &found, Raw: map[string]any{
		"ghost_project_id": meta["project_id"], "active": meta["active"], "probe": meta["probe"], "execution_status": meta["status"], "execution_error": meta["err"], "partial_results": status != "done", "replayed_from_saved_session": *sessionID,
	}}, Assets: converted}
	var projectID sql.NullInt64
	if err := db.QueryRow("SELECT project_id FROM sessions WHERE id=?", *sessionID).Scan(&projectID); err != nil {
		return err
	}
	if projectID.Valid {
		request.Task.Raw.(map[string]any)["ghost_project_id"] = projectID.Int64
	}
	cfg, err := hae.PlatformConfigFromEnv()
	if err != nil {
		return err
	}
	// Allow a single evidence-rich batch to finish before a retry starts.
	if cfg.HTTPTimeout < 2*time.Minute {
		cfg.HTTPTimeout = 2 * time.Minute
	}
	client, err := hae.NewPlatformClient(hae.New(), cfg)
	if err != nil {
		return err
	}
	if !client.Enabled() {
		return fmt.Errorf("AssetX integration not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	persist := func() error {
		data, err := json.MarshalIndent(state, "", "  ")
		if err != nil {
			return err
		}
		if err = os.WriteFile(*stateFile+".tmp", data, 0600); err != nil {
			return err
		}
		return os.Rename(*stateFile+".tmp", *stateFile)
	}
	result, err := client.IngestWithProgress(ctx, request, state.Offset, state.Result, func(offset int, result hae.IngestResult) error {
		state.Offset, state.Result = offset, result
		if err := persist(); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"acknowledged": offset, "expected": state.Expected, "rejected": result.Rejected, "task_id": result.TaskID})
	})
	if err != nil {
		return err
	}
	state.Result = result
	state.Complete = true
	if err := persist(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(state)
}
