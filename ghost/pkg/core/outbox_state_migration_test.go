package core

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestOutboxLegacyMigrationPreservesPayloadAndReleasesLargeWrites(t *testing.T) {
	useTemporaryStorage(t)
	if err := os.MkdirAll("data", 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", DBPath)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"ciphertext":"` + strings.Repeat("x", 8<<20) + `"}`)
	_, err = db.Exec(`CREATE TABLE assetx_outbox (
	 id INTEGER PRIMARY KEY AUTOINCREMENT,kind TEXT NOT NULL,payload BLOB NOT NULL,dedup_hash TEXT NOT NULL,
	 status TEXT NOT NULL,attempts INTEGER NOT NULL,available_at TEXT NOT NULL,lease_until TEXT,last_error TEXT NOT NULL,
	 created_at TEXT NOT NULL,updated_at TEXT NOT NULL,delivered_at TEXT,UNIQUE(kind,dedup_hash));
	 CREATE INDEX idx_assetx_outbox_due ON assetx_outbox(status,available_at,id)`)
	if err != nil {
		t.Fatal(err)
	}
	stamp := sortableDBTime(time.Now().Add(-time.Hour))
	if _, err := db.Exec(`INSERT INTO assetx_outbox VALUES(91,'rule_matches',?,'fixture','pending',2,?,NULL,'old error',?,?,NULL)`, payload, stamp, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for attempt := 0; attempt < 2; attempt++ {
		if err := InitDB(); err != nil {
			t.Fatal("migration/restart", err)
		}
	}
	db, err = openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var original []byte
	var initialUpdated string
	if err := db.QueryRow(`SELECT payload,updated_at FROM assetx_outbox_content WHERE id=91`).Scan(&original, &initialUpdated); err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(original) != sha256.Sum256(payload) || initialUpdated != stamp {
		t.Fatal("migration changed original content")
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	items, err := ClaimDueAssetXOutbox(1, time.Minute)
	if err != nil || len(items) != 1 || items[0].ID != 91 || items[0].Attempts != 3 || !bytes.Equal(items[0].Payload, payload) {
		t.Fatalf("claim migrated: items=%d err=%v", len(items), err)
	}
	if err := MarkAssetXOutboxDelivered(91); err != nil {
		t.Fatal(err)
	}
	var status, contentUpdated, viewStatus string
	if err := db.QueryRow(`SELECT status,updated_at FROM assetx_outbox_content WHERE id=91`).Scan(&status, &contentUpdated); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT status FROM assetx_outbox WHERE id=91`).Scan(&viewStatus); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || contentUpdated != stamp || viewStatus != "delivered" {
		t.Fatal("state mutation rewrote immutable payload row or compatibility view is stale")
	}
	if info, err := os.Stat(DBPath + "-wal"); err != nil || info.Size() > 1<<20 {
		t.Fatalf("8 MiB payload was rewritten for metadata change: info=%v err=%v", info, err)
	}
	var fk int
	if err := db.QueryRow(`PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatal("foreign keys lost", err)
	}
	newItem, err := EnqueueAssetXOutbox("ingest", json.RawMessage(`{"new":true}`), "")
	if err != nil || newItem.ID <= 91 {
		t.Fatal("identity sequence lost", err)
	}
	if _, err := db.Exec(`UPDATE assetx_outbox SET delivered_at=? WHERE id=91`, stamp); err != nil {
		t.Fatal(err)
	}
	if count, err := PruneAssetXOutbox(time.Now()); err != nil || count != 1 {
		t.Fatal("prune cascade", count, err)
	}
	for _, table := range []string{"assetx_outbox_state", "assetx_outbox_content"} {
		var count int
		if err := db.QueryRow(`SELECT count(*) FROM ` + table + ` WHERE id=91`).Scan(&count); err != nil || count != 0 {
			t.Fatal("orphan outbox record", table, err)
		}
	}
}
