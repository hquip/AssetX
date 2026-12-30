package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLegacyJSPayloadLimitMigrationPreservesRowsIndexesAndForeignKeys(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "legacy payload", "running")
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Restore the two previous constrained leaf schemas with real fixtures.
	for _, statement := range []string{
		`DROP TABLE project_js_run_payloads`,
		`CREATE TABLE project_js_run_payloads(run_id INTEGER PRIMARY KEY REFERENCES project_js_runs(id) ON DELETE CASCADE,codec TEXT NOT NULL DEFAULT 'gzip-json' CHECK(codec='gzip-json'),payload BLOB NOT NULL CHECK(length(payload)<=67108864),original_size INTEGER NOT NULL CHECK(original_size BETWEEN 0 AND 67108864),checksum TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL)`,
		`DROP TABLE project_js_page_checkpoints`,
		`CREATE TABLE project_js_page_checkpoints(run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,page_url TEXT NOT NULL,checkpoint TEXT NOT NULL CHECK(length(checkpoint)<=16777216),created_at TEXT NOT NULL,updated_at TEXT NOT NULL,PRIMARY KEY(run_id,page_url))`,
		`CREATE INDEX idx_project_js_checkpoints_updated ON project_js_page_checkpoints(run_id,updated_at,page_url)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	payload := json.RawMessage(`{"legacy":true}`)
	compressed, digest, _ := compressProjectJSPayload(payload)
	if _, err := db.Exec(`INSERT INTO project_js_run_payloads VALUES(?,'gzip-json',?,?,?,'then','then')`, run.ID, compressed, len(payload), digest); err != nil {
		t.Fatal(err)
	}
	if err := SaveProjectJSPageCheckpoint(project.ID, run.ID, "https://example.test/", payload); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := InitDB(); err != nil {
			t.Fatalf("migration %d: %v", attempt, err)
		}
	}
	stored, err := LoadProjectJSRunPayload(project.ID, run.ID)
	if err != nil || string(stored) != string(payload) {
		t.Fatalf("existing payload lost: %v", err)
	}
	checkpoint, err := LoadProjectJSPageCheckpoint(project.ID, run.ID, "https://example.test/")
	if err != nil || string(checkpoint.Checkpoint) != string(payload) {
		t.Fatalf("existing checkpoint lost: %v", err)
	}
	var schema, indexSQL string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE name='project_js_page_checkpoints'`).Scan(&schema); err != nil || strings.Contains(schema, "16777216") {
		t.Fatalf("checkpoint limit remained: %v %s", err, schema)
	}
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE name='idx_project_js_checkpoints_updated'`).Scan(&indexSQL); err != nil {
		t.Fatalf("checkpoint index lost: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO project_js_page_checkpoints VALUES(999999,'https://example.test/', '{}','now','now')`); err == nil {
		t.Fatal("migration lost foreign key enforcement")
	}
	if _, err := db.Exec(`DELETE FROM project_js_runs WHERE id=?`, run.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"project_js_run_payloads", "project_js_page_checkpoints"} {
		var count int
		if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("cascade lost for %s: %v count=%d", table, err, count)
		}
	}
}
