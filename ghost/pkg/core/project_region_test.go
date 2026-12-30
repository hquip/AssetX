package core

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestProjectRegionMigrationAndFiltering(t *testing.T) {
	useTemporaryStorage(t)
	if err := os.MkdirAll(filepath.Dir(DBPath), 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", DBPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE projects (
		id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, type TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
		created_at TEXT NOT NULL, updated_at TEXT NOT NULL
	);
	INSERT INTO projects(name,type,description,status,created_at,updated_at)
	VALUES('Existing SRC','bug_bounty','keep me','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')`)
	legacy.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := InitDB(); err != nil {
			t.Fatalf("idempotent migration %d: %v", i, err)
		}
	}
	existing, err := GetProject(1)
	if err != nil || existing.Region != "domestic" || existing.Description != "keep me" {
		t.Fatalf("legacy project changed: %+v, %v", existing, err)
	}
	foreign, err := CreateProject("Foreign SRC", "bug_bounty", "", "active", "foreign")
	if err != nil || foreign.Region != "foreign" {
		t.Fatalf("create foreign project: %+v, %v", foreign, err)
	}
	updated, err := UpdateProject(foreign.ID, foreign.Name, foreign.Type, "edited", "paused")
	if err != nil || updated.Region != "foreign" {
		t.Fatalf("legacy update must preserve region: %+v, %v", updated, err)
	}
	page, err := ListProjectsPage(1, 1, "foreign")
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != foreign.ID {
		t.Fatalf("foreign pagination mismatch: %+v, %v", page, err)
	}
	empty, err := ListProjectsPage(2, 1, "foreign")
	if err != nil || empty.Total != 1 || len(empty.Items) != 0 {
		t.Fatalf("foreign empty page count: %+v, %v", empty, err)
	}
	all, err := ListProjectsPage(1, 200)
	if err != nil || all.Total != 2 {
		t.Fatalf("unfiltered API compatibility: %+v, %v", all, err)
	}
	if _, err := CreateProject("Invalid", "src", "", "active", "other"); err == nil {
		t.Fatal("invalid region accepted on create")
	}
	if _, err := UpdateProject(foreign.ID, foreign.Name, foreign.Type, "", "active", "other"); err == nil {
		t.Fatal("invalid region accepted on update")
	}
	if _, err := ListProjectsPage(1, 30, "other"); err == nil {
		t.Fatal("invalid filter accepted")
	}
	if _, err := UpdateProject(foreign.ID, foreign.Name, foreign.Type, "edited", "active", "domestic"); err != nil {
		t.Fatal(err)
	}
	page, err = ListProjectsPage(1, 30, "foreign")
	if err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Fatalf("moving groups did not remove foreign project: %+v, %v", page, err)
	}
}
