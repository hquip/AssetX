package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type JSCheckpointDeliveryBatch struct {
	After   int64
	Through int64
	Pages   []ProjectJSPageCheckpoint
}

// SQLite's rowid is an insertion cursor, unlike URL ordering which can miss
// later discoveries that sort before a previously delivered URL.
func NextJSCheckpointDeliveryBatch(projectID, runID int) (JSCheckpointDeliveryBatch, error) {
	var batch JSCheckpointDeliveryBatch
	db, err := openDB()
	if err != nil {
		return batch, err
	}
	defer db.Close()
	if err = ensureProjectJSRun(db, projectID, runID); err != nil {
		return batch, err
	}
	err = db.QueryRow(`SELECT after_rowid FROM project_js_delivery_state WHERE run_id=?`, runID).Scan(&batch.After)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return batch, err
	}
	batch.Through = batch.After
	rows, err := db.Query(`SELECT rowid,page_url,checkpoint,created_at,updated_at FROM project_js_page_checkpoints
	 WHERE run_id=? AND rowid>? ORDER BY rowid LIMIT 100`, runID, batch.After)
	if err != nil {
		return batch, err
	}
	defer rows.Close()
	for rows.Next() {
		var item ProjectJSPageCheckpoint
		var created, updated, encoded string
		var rowid int64
		if err = rows.Scan(&rowid, &item.PageURL, &encoded, &created, &updated); err != nil {
			return batch, err
		}
		if !json.Valid([]byte(encoded)) {
			return batch, fmt.Errorf("invalid checkpoint in run %d", runID)
		}
		item.RunID = runID
		item.Checkpoint = json.RawMessage(encoded)
		item.CreatedAt = parseDBTime(created)
		item.UpdatedAt = parseDBTime(updated)
		batch.Pages = append(batch.Pages, item)
		batch.Through = rowid
	}
	return batch, rows.Err()
}

// The encrypted outbox entry and cursor advance commit together. A crash
// cannot mark pages queued without durable delivery, or lose a later URL.
func QueueJSCheckpointDelivery(projectID, runID int, batch JSCheckpointDeliveryBatch, payload json.RawMessage, dedup string) (AssetXOutboxItem, error) {
	var empty AssetXOutboxItem
	if len(batch.Pages) == 0 || batch.Through <= batch.After {
		return empty, fmt.Errorf("empty checkpoint delivery batch")
	}
	kind, payload, dedup, err := normalizeAssetXOutboxInput("ingest", payload, dedup)
	if err != nil {
		return empty, err
	}
	db, err := openDB()
	if err != nil {
		return empty, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if err = lockProjectJSRunForWrite(tx, projectID, runID); err != nil {
		return empty, err
	}
	var current int64
	err = tx.QueryRow(`SELECT after_rowid FROM project_js_delivery_state WHERE run_id=?`, runID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return empty, err
	}
	if current != batch.After {
		return empty, fmt.Errorf("checkpoint delivery cursor changed")
	}
	now := sortableDBTime(time.Now())
	_, err = tx.Exec(`INSERT INTO assetx_outbox_content(kind,payload,dedup_hash,status,attempts,available_at,last_error,created_at,updated_at)
	 VALUES(?,?,?,'pending',0,?,'',?,?) ON CONFLICT(kind,dedup_hash) DO NOTHING`, kind, []byte(payload), dedup, now, now, now)
	if err != nil {
		return empty, err
	}
	_, err = tx.Exec(`INSERT INTO project_js_delivery_state(run_id,after_rowid,queued_pages,updated_at) VALUES(?,?,?,?)
	 ON CONFLICT(run_id) DO UPDATE SET after_rowid=excluded.after_rowid,queued_pages=queued_pages+excluded.queued_pages,updated_at=excluded.updated_at`, runID, batch.Through, len(batch.Pages), now)
	if err != nil {
		return empty, err
	}
	item, err := scanAssetXOutboxItem(tx.QueryRow(`SELECT `+assetXOutboxSelectColumns+` FROM assetx_outbox WHERE kind=? AND dedup_hash=?`, kind, dedup))
	if err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return item, nil
}
