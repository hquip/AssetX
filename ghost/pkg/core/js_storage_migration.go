package core

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

var legacyJSPayloadChecks = []*regexp.Regexp{
	regexp.MustCompile(`(?i)CHECK\s*\(\s*length\s*\(\s*payload\s*\)\s*<=\s*67108864\s*\)`),
	regexp.MustCompile(`(?i)CHECK\s*\(\s*original_size\s+BETWEEN\s+0\s+AND\s+67108864\s*\)`),
	regexp.MustCompile(`(?i)CHECK\s*\(\s*length\s*\(\s*checkpoint\s*\)\s*<=\s*16777216\s*\)`),
}

// SQLite cannot drop a CHECK constraint. Rebuild only the two leaf tables
// atomically, preserving rows, indexes, triggers and parent foreign keys.
// No backup copy remains after commit; failed migrations roll back in place.
func migrateProjectJSPayloadLimits(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin JS payload schema migration: %w", err)
	}
	defer tx.Rollback()
	for _, table := range []string{"project_js_run_payloads", "project_js_page_checkpoints"} {
		var schema string
		if err := tx.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&schema); err != nil {
			return fmt.Errorf("inspect %s schema: %w", table, err)
		}
		updated := schema
		for index, pattern := range legacyJSPayloadChecks {
			replacement := ""
			if index == 1 {
				replacement = "CHECK(original_size >= 0)"
			}
			updated = pattern.ReplaceAllString(updated, replacement)
		}
		if updated == schema {
			continue
		}
		rows, err := tx.Query(`SELECT sql FROM sqlite_master WHERE tbl_name=? AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type,name`, table)
		if err != nil {
			return fmt.Errorf("inspect %s schema objects: %w", table, err)
		}
		var objects []string
		for rows.Next() {
			var statement string
			if err := rows.Scan(&statement); err != nil {
				rows.Close()
				return err
			}
			objects = append(objects, statement)
		}
		iterationErr := rows.Err()
		rows.Close()
		if iterationErr != nil {
			return iterationErr
		}
		temporary := table + "_unlimited_migrate"
		// Table names are the fixed allowlist above, never user input.
		statements := []string{
			strings.Replace(updated, table, temporary, 1),
			"INSERT INTO " + temporary + " SELECT * FROM " + table,
			"DROP TABLE " + table,
			"ALTER TABLE " + temporary + " RENAME TO " + table,
		}
		statements = append(statements, objects...)
		for _, statement := range statements {
			if _, err := tx.Exec(statement); err != nil {
				return fmt.Errorf("migrate %s payload constraints: %w", table, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit JS payload schema migration: %w", err)
	}
	return nil
}
