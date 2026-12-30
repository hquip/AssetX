package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/hquip/agent_ai/pkg/models"
)

// WalkProjectSessionHistory visits every project snapshot, newest first, with
// its deduplicated observations. Session metadata is paged and observations are
// loaded one snapshot at a time. The read transaction keeps both pagination and
// observations consistent when sessions are saved or deleted during traversal.
// Callbacks must not retain all observations if bounded memory is required.
func WalkProjectSessionHistory(ctx context.Context, projectID, pageSize int, visit func(Session, []*models.Asset) error) error {
	if projectID <= 0 {
		return ErrProjectNotFound
	}
	if visit == nil {
		return fmt.Errorf("project %d history: visitor is required", projectID)
	}
	_, pageSize = normalizePage(1, pageSize)
	db, err := openDB()
	if err != nil {
		return fmt.Errorf("project %d history: %w", projectID, err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("project %d history: begin read transaction: %w", projectID, err)
	}
	defer tx.Rollback()
	if _, err := projectByID(tx, projectID); err != nil {
		return fmt.Errorf("project %d history: %w", projectID, err)
	}
	var cursorID int
	for page := 1; ; page++ {
		items, err := projectSessionHistoryPage(ctx, tx, projectID, cursorID, pageSize)
		if err != nil {
			return fmt.Errorf("project %d history page %d: %w", projectID, page, err)
		}
		for _, session := range items {
			assets, err := projectSessionHistoryAssets(ctx, tx, session.ID)
			if err != nil {
				return fmt.Errorf("project %d history session %d: %w", projectID, session.ID, err)
			}
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("project %d history session %d: %w", projectID, session.ID, err)
			}
			if err := visit(session, assets); err != nil {
				return fmt.Errorf("project %d history session %d: %w", projectID, session.ID, err)
			}
		}
		if len(items) < pageSize {
			break
		}
		cursorID = items[len(items)-1].ID
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("project %d history: %w", projectID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("project %d history: finish read transaction: %w", projectID, err)
	}
	return nil
}

func projectSessionHistoryPage(ctx context.Context, tx *sql.Tx, projectID, cursorID, pageSize int) ([]Session, error) {
	query := `SELECT id,project_id,name,query,targets,asset_count,meta,
		COALESCE(notes,''),created_at FROM sessions WHERE project_id=?`
	args := []any{projectID}
	if cursorID != 0 {
		// Compare the persisted timestamp, including legacy formats, rather than
		// reformatting the parsed time. ID breaks ties for equal timestamps.
		query += ` AND (created_at,id) < (SELECT created_at,id FROM sessions WHERE id=?)`
		args = append(args, cursorID)
	}
	query += ` ORDER BY created_at DESC,id DESC LIMIT ?`
	args = append(args, pageSize)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query sessions: %w", err)
	}
	defer rows.Close()
	items := make([]Session, 0, pageSize)
	for rows.Next() {
		session, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		items = append(items, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return items, nil
}

func projectSessionHistoryAssets(ctx context.Context, tx *sql.Tx, sessionID int) ([]*models.Asset, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id,data FROM assets
		WHERE session_id=? AND is_raw=0 ORDER BY id`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("query observations: %w", err)
	}
	defer rows.Close()
	var assets []*models.Asset
	for rows.Next() {
		var id int
		var data string
		if err := rows.Scan(&id, &data); err != nil {
			return nil, fmt.Errorf("scan observation: %w", err)
		}
		var asset *models.Asset
		if err := json.Unmarshal([]byte(data), &asset); err != nil {
			return nil, fmt.Errorf("decode observation %d: %w", id, err)
		}
		if asset == nil {
			return nil, fmt.Errorf("decode observation %d: null asset", id)
		}
		assets = append(assets, asset)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate observations: %w", err)
	}
	return assets, nil
}
