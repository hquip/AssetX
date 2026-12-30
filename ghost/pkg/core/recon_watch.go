package core

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

type ReconWatch struct {
	ProjectID       int             `json:"project_id"`
	Enabled         bool            `json:"enabled"`
	IntervalMinutes int             `json:"interval_minutes"`
	Settings        json.RawMessage `json:"settings"`
	NextRunAt       int64           `json:"next_run_at"`
	LastRunID       string          `json:"last_run_id"`
	LastError       string          `json:"last_error,omitempty"`
}

func reconWatchDB() (*sql.DB, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS project_recon_watch (project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,enabled INTEGER NOT NULL DEFAULT 0,interval_minutes INTEGER NOT NULL DEFAULT 1440,settings TEXT NOT NULL DEFAULT '{}',next_run_at INTEGER NOT NULL DEFAULT 0,last_run_id TEXT NOT NULL DEFAULT '',last_error TEXT NOT NULL DEFAULT '')`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func GetReconWatch(projectID int) (ReconWatch, error) {
	if _, err := GetProject(projectID); err != nil {
		return ReconWatch{}, err
	}
	db, err := reconWatchDB()
	if err != nil {
		return ReconWatch{}, err
	}
	defer db.Close()
	item := ReconWatch{ProjectID: projectID, IntervalMinutes: 1440, Settings: json.RawMessage(`{}`)}
	var settings string
	err = db.QueryRow(`SELECT enabled,interval_minutes,settings,next_run_at,last_run_id,last_error FROM project_recon_watch WHERE project_id=?`, projectID).Scan(&item.Enabled, &item.IntervalMinutes, &settings, &item.NextRunAt, &item.LastRunID, &item.LastError)
	if err == sql.ErrNoRows {
		return item, nil
	}
	item.Settings = json.RawMessage(settings)
	return item, err
}

func SaveReconWatch(item ReconWatch) (ReconWatch, error) {
	if _, err := GetProject(item.ProjectID); err != nil {
		return ReconWatch{}, err
	}
	if item.IntervalMinutes < 0 || (item.Enabled && item.IntervalMinutes < 1) {
		return ReconWatch{}, fmt.Errorf("enabled revisit interval must be positive")
	}
	if !json.Valid(item.Settings) {
		return ReconWatch{}, fmt.Errorf("invalid watch settings")
	}
	db, err := reconWatchDB()
	if err != nil {
		return ReconWatch{}, err
	}
	defer db.Close()
	next := int64(0)
	if item.Enabled {
		next = time.Now().UTC().Add(time.Duration(item.IntervalMinutes) * time.Minute).Unix()
	}
	_, err = db.Exec(`INSERT INTO project_recon_watch(project_id,enabled,interval_minutes,settings,next_run_at) VALUES(?,?,?,?,?) ON CONFLICT(project_id) DO UPDATE SET enabled=excluded.enabled,interval_minutes=excluded.interval_minutes,settings=excluded.settings,next_run_at=excluded.next_run_at,last_error=''`, item.ProjectID, item.Enabled, item.IntervalMinutes, string(item.Settings), next)
	if err != nil {
		return ReconWatch{}, err
	}
	return GetReconWatch(item.ProjectID)
}

func DueReconWatches(now time.Time) ([]ReconWatch, error) {
	db, err := reconWatchDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT project_id,enabled,interval_minutes,settings,next_run_at,last_run_id,last_error FROM project_recon_watch WHERE enabled=1 AND next_run_at<=? ORDER BY next_run_at,project_id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []ReconWatch
	for rows.Next() {
		var item ReconWatch
		var settings string
		if err = rows.Scan(&item.ProjectID, &item.Enabled, &item.IntervalMinutes, &settings, &item.NextRunAt, &item.LastRunID, &item.LastError); err != nil {
			return nil, err
		}
		item.Settings = json.RawMessage(settings)
		items = append(items, item)
	}
	return items, rows.Err()
}

func ClaimReconWatch(item ReconWatch, now time.Time) (bool, error) {
	db, err := reconWatchDB()
	if err != nil {
		return false, err
	}
	defer db.Close()
	result, err := db.Exec(`UPDATE project_recon_watch SET next_run_at=? WHERE project_id=? AND enabled=1 AND next_run_at=?`, now.Add(time.Duration(item.IntervalMinutes)*time.Minute).Unix(), item.ProjectID, item.NextRunAt)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func FinishReconWatchDispatch(projectID int, runID, message string) error {
	db, err := reconWatchDB()
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`UPDATE project_recon_watch SET last_run_id=?,last_error=? WHERE project_id=?`, runID, message, projectID)
	return err
}
