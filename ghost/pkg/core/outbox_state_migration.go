package core

import (
	"database/sql"
	"fmt"
)

// The payload table is the original table, renamed without copying its BLOBs.
// Only the small delivery state is copied. Updating a lease or retry counter
// must never rewrite tens of megabytes of encrypted report evidence.
func migrateAssetXOutboxState(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var kind string
	err = tx.QueryRow(`SELECT type FROM sqlite_master WHERE name='assetx_outbox'`).Scan(&kind)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if kind == "view" {
		var exists int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='assetx_outbox_state' AND type='table'`).Scan(&exists); err != nil || exists != 1 {
			return fmt.Errorf("outbox state schema is incomplete: %w", err)
		}
		return tx.Commit()
	}
	if kind == "" {
		if _, err := tx.Exec(`CREATE TABLE assetx_outbox (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL CHECK(kind IN ('ingest','rule_matches')),
			payload BLOB NOT NULL CHECK(length(payload)<=67108864),
			dedup_hash TEXT NOT NULL CHECK(length(dedup_hash) BETWEEN 1 AND 128),
			status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','processing','failed','delivered','dead')),
			attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
			available_at TEXT NOT NULL,lease_until TEXT,
			last_error TEXT NOT NULL DEFAULT '' CHECK(length(last_error)<=16384),
			created_at TEXT NOT NULL,updated_at TEXT NOT NULL,delivered_at TEXT,
			UNIQUE(kind,dedup_hash))`); err != nil {
			return err
		}
	}
	statements := []string{
		`ALTER TABLE assetx_outbox RENAME TO assetx_outbox_content`,
		`CREATE TABLE assetx_outbox_state (
			id INTEGER PRIMARY KEY REFERENCES assetx_outbox_content(id) ON DELETE CASCADE,
			kind TEXT NOT NULL CHECK(kind IN ('ingest','rule_matches')),
			dedup_hash TEXT NOT NULL CHECK(length(dedup_hash) BETWEEN 1 AND 128),
			status TEXT NOT NULL CHECK(status IN ('pending','processing','failed','delivered','dead')),
			attempts INTEGER NOT NULL CHECK(attempts>=0),available_at TEXT NOT NULL,lease_until TEXT,
			last_error TEXT NOT NULL CHECK(length(last_error)<=16384),
			created_at TEXT NOT NULL,updated_at TEXT NOT NULL,delivered_at TEXT,
			UNIQUE(kind,dedup_hash))`,
		`INSERT INTO assetx_outbox_state SELECT id,kind,dedup_hash,status,attempts,available_at,lease_until,last_error,created_at,updated_at,delivered_at FROM assetx_outbox_content`,
		`CREATE INDEX idx_assetx_outbox_state_due ON assetx_outbox_state(status,available_at,id)`,
		`CREATE INDEX idx_assetx_outbox_state_lease ON assetx_outbox_state(status,lease_until,id)`,
		`CREATE INDEX idx_assetx_outbox_state_delivered ON assetx_outbox_state(status,delivered_at,id)`,
		`CREATE TRIGGER assetx_outbox_content_insert AFTER INSERT ON assetx_outbox_content BEGIN
			INSERT INTO assetx_outbox_state VALUES(NEW.id,NEW.kind,NEW.dedup_hash,NEW.status,NEW.attempts,NEW.available_at,NEW.lease_until,NEW.last_error,NEW.created_at,NEW.updated_at,NEW.delivered_at);
		END`,
		`CREATE VIEW assetx_outbox AS SELECT s.id,s.kind,c.payload,s.dedup_hash,s.status,s.attempts,s.available_at,s.lease_until,s.last_error,s.created_at,s.updated_at,s.delivered_at
			FROM assetx_outbox_state s JOIN assetx_outbox_content c ON c.id=s.id`,
		// Keep existing diagnostic readers and small legacy metadata writes
		// compatible. The production writer uses the compact state directly.
		`CREATE TRIGGER assetx_outbox_view_update INSTEAD OF UPDATE ON assetx_outbox BEGIN
			UPDATE assetx_outbox_state SET kind=NEW.kind,dedup_hash=NEW.dedup_hash,status=NEW.status,attempts=NEW.attempts,available_at=NEW.available_at,lease_until=NEW.lease_until,last_error=NEW.last_error,created_at=NEW.created_at,updated_at=NEW.updated_at,delivered_at=NEW.delivered_at WHERE id=OLD.id;
			UPDATE assetx_outbox_content SET payload=NEW.payload WHERE id=OLD.id AND NEW.payload IS NOT OLD.payload;
		END`,
	}
	for _, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			return fmt.Errorf("migrate compact outbox state: %w", err)
		}
	}
	return tx.Commit()
}
