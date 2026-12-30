package core

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func useTemporaryStorage(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
}

func TestProjectStorageMigratesLegacySessions(t *testing.T) {
	useTemporaryStorage(t)
	if err := os.MkdirAll(filepath.Dir(DBPath), 0700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	legacy, err := sql.Open("sqlite", DBPath)
	if err != nil {
		t.Fatalf("open legacy database: %v", err)
	}
	_, err = legacy.Exec(`
		CREATE TABLE sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
		INSERT INTO sessions(name) VALUES ('legacy-session');
	`)
	if err != nil {
		legacy.Close()
		t.Fatalf("create legacy schema: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("close legacy database: %v", err)
	}

	if err := InitDB(); err != nil {
		t.Fatalf("migrate legacy database: %v", err)
	}
	if err := InitDB(); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}

	sessions, err := ListSessions()
	if err != nil {
		t.Fatalf("list migrated sessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].Name != "legacy-session" || sessions[0].ProjectID != nil {
		t.Fatalf("legacy session was not preserved: %+v", sessions)
	}

	db, err := openDB()
	if err != nil {
		t.Fatalf("open migrated database: %v", err)
	}
	defer db.Close()
	columns, err := tableColumns(db, "sessions")
	if err != nil {
		t.Fatalf("inspect sessions: %v", err)
	}
	if _, ok := columns["project_id"]; !ok {
		t.Fatal("sessions.project_id was not added")
	}
	for _, table := range []string{"projects", "project_scopes", "project_js_runs"} {
		var name string
		if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			t.Fatalf("missing migrated table %s: %v", table, err)
		}
	}
	var sessionProjectFK int
	rows, err := db.Query(`PRAGMA foreign_key_list(sessions)`)
	if err != nil {
		t.Fatalf("inspect session foreign keys: %v", err)
	}
	for rows.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			rows.Close()
			t.Fatalf("scan session foreign key: %v", err)
		}
		if table == "projects" && from == "project_id" && onDelete == "SET NULL" {
			sessionProjectFK++
		}
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close foreign keys: %v", err)
	}
	if sessionProjectFK != 1 {
		t.Fatalf("expected sessions.project_id SET NULL foreign key, got %d", sessionProjectFK)
	}
}

func TestProjectStorageCRUDAndCascade(t *testing.T) {
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	if _, err := CreateProject("   ", "src", "", "active"); err == nil {
		t.Fatal("blank project name was accepted")
	}
	if _, err := CreateProject("invalid", "src", "", "unknown"); err == nil {
		t.Fatal("invalid project status was accepted")
	}

	first, err := CreateProject("  Example SRC  ", "  src  ", "  primary engagement  ", "")
	if err != nil {
		t.Fatalf("create first project: %v", err)
	}
	second, err := CreateProject("Second", "internal", "", "paused")
	if err != nil {
		t.Fatalf("create second project: %v", err)
	}
	if first.Name != "Example SRC" || first.Type != "src" || first.Status != "active" {
		t.Fatalf("project fields were not normalized: %+v", first)
	}
	page, err := ListProjectsPage(0, 1)
	if err != nil {
		t.Fatalf("list project page: %v", err)
	}
	if page.Page != 1 || page.PageSize != 1 || page.Total != 2 || page.TotalPages != 2 || len(page.Items) != 1 {
		t.Fatalf("unexpected project page: %+v", page)
	}
	first, err = UpdateProject(first.ID, "Example Program", "src", "updated", "archived")
	if err != nil {
		t.Fatalf("update project: %v", err)
	}
	if first.Name != "Example Program" || first.Status != "archived" || first.UpdatedAt.IsZero() {
		t.Fatalf("unexpected updated project: %+v", first)
	}
	if _, err := GetProject(999999); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("missing project error = %v", err)
	}

	scopes, err := ReplaceProjectScopes(first.ID, []ProjectScope{
		{ScopeType: "ROOT_DOMAIN", Value: " Example.COM. ", Note: " primary "},
		{ScopeType: "icp", Value: "ICP-123", Note: "备案"},
	})
	if err != nil {
		t.Fatalf("replace project scopes: %v", err)
	}
	if len(scopes) != 2 || scopes[0].Value != "example.com" || scopes[0].Note != "primary" {
		t.Fatalf("unexpected normalized scopes: %+v", scopes)
	}
	_, err = ReplaceProjectScopes(first.ID, []ProjectScope{
		{ScopeType: "root_domain", Value: "duplicate.example"},
		{ScopeType: "root_domain", Value: "DUPLICATE.EXAMPLE."},
	})
	if !errors.Is(err, ErrProjectScopeExists) {
		t.Fatalf("duplicate replace error = %v", err)
	}
	unchanged, err := ListProjectScopes(first.ID)
	if err != nil || len(unchanged) != 2 || unchanged[0].Value != "example.com" {
		t.Fatalf("failed replace changed prior scopes: err=%v scopes=%+v", err, unchanged)
	}
	if _, err := AddProjectScope(first.ID, ProjectScope{ScopeType: "root_domain", Value: "EXAMPLE.COM"}); !errors.Is(err, ErrProjectScopeExists) {
		t.Fatalf("duplicate add error = %v", err)
	}
	keyword, err := AddProjectScope(first.ID, ProjectScope{ScopeType: "keyword", Value: "example product"})
	if err != nil {
		t.Fatalf("add keyword scope: %v", err)
	}
	if err := DeleteProjectScope(second.ID, keyword.ID); !errors.Is(err, ErrProjectScopeNotFound) {
		t.Fatalf("cross-project scope deletion error = %v", err)
	}
	if err := DeleteProjectScope(first.ID, keyword.ID); err != nil {
		t.Fatalf("delete keyword scope: %v", err)
	}

	legacySessionID, err := SaveSession("legacy-compatible", "q", "t", nil, map[string]any{"legacy": true})
	if err != nil {
		t.Fatalf("legacy SaveSession: %v", err)
	}
	asset := (&models.Asset{}).WithDomain("app.example.com")
	projectSessionID, err := SaveSessionWithRawForProject(
		first.ID, "project-session", "domain=example.com", "example.com",
		[]*models.Asset{asset}, []*models.Asset{asset, asset}, map[string]any{"project": true},
	)
	if err != nil {
		t.Fatalf("save project session: %v", err)
	}
	if _, err := SaveSessionForProject(999999, "bad", "", "", nil, nil); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("invalid project session error = %v", err)
	}
	projectSessions, err := ListProjectSessions(first.ID, 1, 20)
	if err != nil {
		t.Fatalf("list project sessions: %v", err)
	}
	if projectSessions.Total != 1 || projectSessions.Items[0].ID != projectSessionID || projectSessions.Items[0].ProjectID == nil || *projectSessions.Items[0].ProjectID != first.ID {
		t.Fatalf("unexpected project sessions: %+v", projectSessions)
	}
	allSessions, err := ListSessionsPage(1, 20)
	if err != nil || allSessions.Total != 2 {
		t.Fatalf("legacy/global sessions changed: err=%v page=%+v", err, allSessions)
	}

	run, err := SaveProjectJSRun(ProjectJSRun{
		ProjectID: first.ID,
		Name:      "  endpoint extraction  ",
		Seeds:     ` ["https://app.example.com/app.js"] `,
		Config:    ` {"depth":2} `,
		Status:    "queued",
	})
	if err != nil {
		t.Fatalf("save JavaScript run: %v", err)
	}
	if run.ID <= 0 || run.Name != "endpoint extraction" || run.Seeds != `["https://app.example.com/app.js"]` {
		t.Fatalf("unexpected JavaScript run: %+v", run)
	}
	run.Status = "done"
	run.Result = `{"endpoints":["/api/users"]}`
	run, err = SaveProjectJSRun(run)
	if err != nil {
		t.Fatalf("update JavaScript run: %v", err)
	}
	runList, err := ListProjectJSRuns(first.ID)
	if err != nil {
		t.Fatalf("list JavaScript runs: %v", err)
	}
	if len(runList) != 1 || runList[0].Config == "" || runList[0].Result != "" {
		t.Fatalf("JavaScript run list loaded result or lost config: %+v", runList)
	}
	runDetail, err := GetProjectJSRun(first.ID, run.ID)
	if err != nil || runDetail.Result != run.Result {
		t.Fatalf("JavaScript run detail: err=%v run=%+v", err, runDetail)
	}
	if _, err := GetProjectJSRun(second.ID, run.ID); !errors.Is(err, ErrProjectJSRunNotFound) {
		t.Fatalf("cross-project JavaScript run error = %v", err)
	}
	if _, err := SaveProjectJSRun(ProjectJSRun{ProjectID: first.ID, Name: "bad", Status: "success"}); err == nil {
		t.Fatal("invalid JavaScript run status was accepted")
	}

	if err := DeleteProject(first.ID); err != nil {
		t.Fatalf("delete project: %v", err)
	}
	if _, err := GetProject(first.ID); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("deleted project lookup error = %v", err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("open database after project deletion: %v", err)
	}
	defer db.Close()
	now := "2026-08-30T00:00:00Z"
	invalidForeignKeys := []struct {
		name string
		stmt string
		args []any
	}{
		{"scope", `INSERT INTO project_scopes(project_id,scope_type,value,note,created_at) VALUES(999999,'keyword','x','',?)`, []any{now}},
		{"session", `INSERT INTO sessions(project_id,name,created_at) VALUES(999999,'invalid',?)`, []any{now}},
		{"JavaScript run", `INSERT INTO project_js_runs(project_id,name,created_at,updated_at) VALUES(999999,'invalid',?,?)`, []any{now, now}},
	}
	for _, check := range invalidForeignKeys {
		if _, err := db.Exec(check.stmt, check.args...); err == nil {
			t.Fatalf("invalid %s foreign key was accepted", check.name)
		}
	}
	for table, projectID := range map[string]int{"project_scopes": first.ID, "project_js_runs": first.ID} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE project_id=?`, projectID).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("project deletion left %d rows in %s", count, table)
		}
	}
	var linked sql.NullInt64
	if err := db.QueryRow(`SELECT project_id FROM sessions WHERE id=?`, projectSessionID).Scan(&linked); err != nil {
		t.Fatalf("load retained project session: %v", err)
	}
	if linked.Valid {
		t.Fatalf("deleted project session still references project %d", linked.Int64)
	}
	var projectAssets int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets WHERE session_id=?`, projectSessionID).Scan(&projectAssets); err != nil {
		t.Fatalf("count retained session assets: %v", err)
	}
	if projectAssets != 3 {
		t.Fatalf("project deletion lost session assets: %d", projectAssets)
	}
	var legacyProject sql.NullInt64
	if err := db.QueryRow(`SELECT project_id FROM sessions WHERE id=?`, legacySessionID).Scan(&legacyProject); err != nil || legacyProject.Valid {
		t.Fatalf("legacy session association changed: value=%v err=%v", legacyProject, err)
	}
	if err := DeleteProject(first.ID); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("repeat project delete error = %v", err)
	}

	rows, err := db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatalf("foreign_key_check: %v", err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("foreign_key_check reported a violation")
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate foreign_key_check: %v", err)
	}
}

func TestOpenDBEnablesForeignKeysOnEveryConnection(t *testing.T) {
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatalf("openDB: %v", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(2)
	ctx := context.Background()
	first, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("first connection: %v", err)
	}
	defer first.Close()
	second, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("second connection: %v", err)
	}
	defer second.Close()
	for index, conn := range []*sql.Conn{first, second} {
		var enabled int
		if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&enabled); err != nil {
			t.Fatalf("connection %d foreign_keys: %v", index+1, err)
		}
		if enabled != 1 {
			t.Fatalf("connection %d foreign_keys=%d", index+1, enabled)
		}
	}
}
