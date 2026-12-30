package core

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var projectJSStructuredTables = []string{"project_js_pages", "project_js_files", "project_js_inline_scripts", "project_js_routes", "project_js_source_maps", "project_js_parameters", "project_js_findings"}

// Validate and index a large result in a private database. Millions of Go
// validation calls and individual inserts must not hold the live writer lock.
// Publication below remains one atomic, set-based copy of the staged rows.
func stageProjectJSStructuredResult(db *sql.DB, runID int, result ProjectJSStructuredResult) (path string, cleanup func(), err error) {
	file, err := os.CreateTemp(filepath.Dir(DBPath), ".ghost-js-index-*.db")
	if err != nil {
		return "", nil, err
	}
	path = file.Name()
	file.Close()
	stagePath := path
	cleanup = func() { os.Remove(stagePath); os.Remove(stagePath + "-journal") }
	staged, err := sql.Open("sqlite", path+"?_pragma=journal_mode(OFF)&_pragma=synchronous(OFF)&_pragma=cache_size(-32768)")
	if err != nil {
		cleanup()
		return "", nil, err
	}
	defer func() {
		staged.Close()
		if err != nil {
			os.Remove(stagePath)
			os.Remove(stagePath + "-journal")
		}
	}()
	staged.SetMaxOpenConns(1)
	for _, table := range projectJSStructuredTables {
		var schema string
		if err = db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&schema); err != nil {
			cleanup()
			return "", nil, err
		}
		if _, err = staged.Exec(schema); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	tx, err := staged.Begin()
	if err == nil {
		err = replaceProjectJSStructuredResultTx(tx, runID, result)
	}
	if err == nil {
		err = tx.Commit()
	} else if tx != nil {
		tx.Rollback()
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func copyProjectJSStructuredStage(tx *sql.Tx, runID int) error {
	for _, table := range projectJSStructuredTables {
		rows, err := tx.Query(`PRAGMA main.table_info(` + table + `)`)
		if err != nil {
			return err
		}
		var columns []string
		for rows.Next() {
			var index, notnull, pk int
			var name, typ string
			var defaultValue any
			if err = rows.Scan(&index, &name, &typ, &notnull, &defaultValue, &pk); err != nil {
				rows.Close()
				return err
			}
			if name != "id" {
				columns = append(columns, name)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(`DELETE FROM main.`+table+` WHERE run_id=?`, runID); err != nil {
			return err
		}
		fields := strings.Join(columns, ",")
		if _, err = tx.Exec(`INSERT INTO main.`+table+`(`+fields+`) SELECT `+fields+` FROM js_publish.`+table+` WHERE run_id=?`, runID); err != nil {
			return fmt.Errorf("publish %s: %w", table, err)
		}
	}
	return nil
}
