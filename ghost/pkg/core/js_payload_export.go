package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

type ProjectJSPayloadInfo struct {
	OriginalSize int    `json:"original_size"`
	Checksum     string `json:"checksum"`
}

func ProjectJSRunPayloadInfo(projectID, runID int) (ProjectJSPayloadInfo, error) {
	var info ProjectJSPayloadInfo
	db, err := openDB()
	if err != nil {
		return info, err
	}
	defer db.Close()
	if err = ensureProjectJSRun(db, projectID, runID); err != nil {
		return info, err
	}
	err = db.QueryRow(`SELECT original_size,checksum FROM project_js_run_payloads WHERE run_id=?`, runID).Scan(&info.OriginalSize, &info.Checksum)
	if errors.Is(err, sql.ErrNoRows) {
		err = db.QueryRow(`SELECT length(CAST(result AS BLOB)) FROM project_js_runs WHERE id=?`, runID).Scan(&info.OriginalSize)
	}
	return info, err
}

func ExportProjectJSRunPayload(projectID, runID int) ([]byte, ProjectJSPayloadInfo, error) {
	info, err := ProjectJSRunPayloadInfo(projectID, runID)
	if err != nil {
		return nil, info, err
	}
	db, err := openDB()
	if err != nil {
		return nil, info, err
	}
	defer db.Close()
	var codec string
	var encoded []byte
	err = db.QueryRow(`SELECT codec,payload FROM project_js_run_payloads WHERE run_id=?`, runID).Scan(&codec, &encoded)
	if err == nil {
		if codec != "gzip-json" {
			return nil, info, fmt.Errorf("unsupported payload codec")
		}
		return encoded, info, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, info, err
	}
	var inline string
	if err = db.QueryRow(`SELECT result FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID).Scan(&inline); err != nil {
		return nil, info, err
	}
	encoded, info.Checksum, err = compressProjectJSPayload(json.RawMessage(inline))
	return encoded, info, err
}
