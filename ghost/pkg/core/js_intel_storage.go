package core

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxInlineProjectJSRunResult = 4 << 20
	MaxJSFindingValueBytes      = 10 << 20
)

// LimitJSFindingValue bounds the queryable and transmitted match value. The
// immutable run payload and page checkpoints retain the original evidence.
// A full digest in the suffix keeps distinct values with long shared prefixes.
func LimitJSFindingValue(value string) string {
	if len(value) <= MaxJSFindingValueBytes {
		return value
	}
	digest := sha256.Sum256([]byte(value))
	suffix := fmt.Sprintf("\n[truncated: original_bytes=%d sha256=%x]", len(value), digest)
	end := MaxJSFindingValueBytes - len(suffix)
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end] + suffix
}

// ProjectJSPage is the body-free fetch metadata retained for a JS intelligence run.
type ProjectJSPage struct {
	ID          int64  `json:"id"`
	RunID       int    `json:"run_id"`
	URL         string `json:"url"`
	Source      string `json:"source,omitempty"`
	Depth       int    `json:"depth"`
	HTTPStatus  int    `json:"http_status"`
	ContentType string `json:"content_type,omitempty"`
	BodyLength  int    `json:"body_length"`
	BodySHA256  string `json:"body_sha256,omitempty"`
	Error       string `json:"error,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
}

type ProjectJSPageCheckpoint struct {
	RunID      int             `json:"run_id"`
	PageURL    string          `json:"page_url"`
	Checkpoint json.RawMessage `json:"checkpoint"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

type ProjectJSFile struct {
	ID             int64    `json:"id"`
	RunID          int      `json:"run_id"`
	URL            string   `json:"url"`
	Source         string   `json:"source,omitempty"`
	Depth          int      `json:"depth"`
	HTTPStatus     int      `json:"http_status"`
	ContentType    string   `json:"content_type,omitempty"`
	BodyLength     int      `json:"body_length"`
	BodySHA256     string   `json:"body_sha256,omitempty"`
	SourceMapURL   string   `json:"source_map_url,omitempty"`
	EndpointCount  int      `json:"endpoint_count"`
	BuiltinMatches int      `json:"builtin_matches"`
	HaEMatches     int      `json:"hae_matches"`
	ReferenceCount int      `json:"reference_count"`
	IsKey          bool     `json:"is_key"`
	KeyScore       int      `json:"key_score"`
	Reasons        []string `json:"reasons"`
}

// ProjectJSInlineScript is body-free metadata for one executable inline
// <script> block discovered in an HTML page.
type ProjectJSInlineScript struct {
	ID             int64    `json:"id"`
	RunID          int      `json:"run_id"`
	PageURL        string   `json:"page_url"`
	ScriptIndex    int      `json:"script_index"`
	Type           string   `json:"type"`
	BodyLength     int      `json:"body_length"`
	BodySHA256     string   `json:"body_sha256,omitempty"`
	EndpointCount  int      `json:"endpoint_count"`
	BuiltinMatches int      `json:"builtin_matches"`
	HaEMatches     int      `json:"hae_matches"`
	IsKey          bool     `json:"is_key"`
	KeyScore       int      `json:"key_score"`
	Reasons        []string `json:"reasons"`
}

type ProjectJSRoute struct {
	ID         int64    `json:"id"`
	RunID      int      `json:"run_id"`
	Value      string   `json:"value"`
	Kind       string   `json:"kind"`
	Methods    []string `json:"methods"`
	Sources    []string `json:"sources"`
	Rules      []string `json:"rules"`
	Parameters []string `json:"parameters"`
}

type ProjectJSSourceMap struct {
	ID               int64    `json:"id"`
	RunID            int      `json:"run_id"`
	URL              string   `json:"url"`
	Version          int      `json:"version"`
	File             string   `json:"file,omitempty"`
	Sources          []string `json:"sources"`
	HasContent       bool     `json:"has_content"`
	BytesRecovered   int      `json:"bytes_recovered"`
	SecretsInContent int      `json:"secrets_in_content"`
}

type ProjectJSParameter struct {
	ID    int64  `json:"id"`
	RunID int    `json:"run_id"`
	Name  string `json:"name"`
	Scope string `json:"scope"`
	Owner string `json:"owner,omitempty"`
}

// ProjectJSFinding only accepts the value safe for display. Raw protected
// matches and platform credentials have no column in the structured store.
type ProjectJSFinding struct {
	ID           int64  `json:"id"`
	RunID        int    `json:"run_id"`
	SourceURL    string `json:"source_url,omitempty"`
	Engine       string `json:"engine"`
	Type         string `json:"type,omitempty"`
	RuleKey      string `json:"rule_key,omitempty"`
	Group        string `json:"group,omitempty"`
	Rule         string `json:"rule,omitempty"`
	DisplayValue string `json:"display_value,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Method       string `json:"method,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Protected    bool   `json:"protected,omitempty"`
}

type ProjectJSStructuredResult struct {
	Pages         []ProjectJSPage         `json:"pages"`
	Files         []ProjectJSFile         `json:"files"`
	InlineScripts []ProjectJSInlineScript `json:"inline_scripts"`
	Routes        []ProjectJSRoute        `json:"routes"`
	SourceMaps    []ProjectJSSourceMap    `json:"source_maps"`
	Parameters    []ProjectJSParameter    `json:"parameters"`
	Findings      []ProjectJSFinding      `json:"findings"`
}

type ProjectJSFilePage struct {
	Items      []ProjectJSFile `json:"items"`
	Page       int             `json:"page"`
	PageSize   int             `json:"page_size"`
	Total      int             `json:"total"`
	TotalPages int             `json:"total_pages"`
}

type ProjectJSInlineScriptPage struct {
	Items      []ProjectJSInlineScript `json:"items"`
	Page       int                     `json:"page"`
	PageSize   int                     `json:"page_size"`
	Total      int                     `json:"total"`
	TotalPages int                     `json:"total_pages"`
}

type ProjectJSRoutePage struct {
	Items      []ProjectJSRoute `json:"items"`
	Page       int              `json:"page"`
	PageSize   int              `json:"page_size"`
	Total      int              `json:"total"`
	TotalPages int              `json:"total_pages"`
}

type projectJSQueryRower interface {
	QueryRow(query string, args ...any) *sql.Row
}

func ensureProjectJSRun(db projectJSQueryRower, projectID, runID int) error {
	if projectID <= 0 {
		return ErrProjectNotFound
	}
	if runID <= 0 {
		return ErrProjectJSRunNotFound
	}
	var found int
	err := db.QueryRow(`SELECT 1 FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrProjectJSRunNotFound
	}
	if err != nil {
		return fmt.Errorf("load JavaScript run: %w", err)
	}
	return nil
}

func lockProjectForWrite(tx *sql.Tx, projectID int) error {
	if projectID <= 0 {
		return ErrProjectNotFound
	}
	res, err := tx.Exec(`UPDATE projects SET updated_at=updated_at WHERE id=?`, projectID)
	if err != nil {
		return fmt.Errorf("lock project: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrProjectNotFound
	}
	return nil
}

func lockProjectJSRunForWrite(tx *sql.Tx, projectID, runID int) error {
	if projectID <= 0 {
		return ErrProjectNotFound
	}
	if runID <= 0 {
		return ErrProjectJSRunNotFound
	}
	res, err := tx.Exec(`UPDATE project_js_runs SET updated_at=updated_at WHERE id=? AND project_id=?`, runID, projectID)
	if err != nil {
		return fmt.Errorf("lock JavaScript run: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrProjectJSRunNotFound
	}
	return nil
}

func compressProjectJSPayload(payload json.RawMessage) ([]byte, string, error) {
	if !json.Valid(payload) {
		return nil, "", fmt.Errorf("JavaScript run payload must be valid JSON")
	}
	var compressed bytes.Buffer
	writer, err := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if err != nil {
		return nil, "", fmt.Errorf("create payload compressor: %w", err)
	}
	if _, err := writer.Write(payload); err != nil {
		return nil, "", fmt.Errorf("compress JavaScript run payload: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, "", fmt.Errorf("finish JavaScript run payload: %w", err)
	}
	digest := sha256.Sum256(payload)
	return compressed.Bytes(), hex.EncodeToString(digest[:]), nil
}

func saveProjectJSRunPayloadTx(tx *sql.Tx, runID int, payload json.RawMessage, now string) error {
	compressed, checksum, err := compressProjectJSPayload(payload)
	if err != nil {
		return err
	}
	return saveEncodedProjectJSRunPayloadTx(tx, runID, compressed, len(payload), checksum, now)
}

func saveEncodedProjectJSRunPayloadTx(tx *sql.Tx, runID int, compressed []byte, originalSize int, checksum, now string) error {
	_, err := tx.Exec(`INSERT INTO project_js_run_payloads(
		run_id,codec,payload,original_size,checksum,created_at,updated_at
	) VALUES(?,'gzip-json',?,?,?,?,?)
	ON CONFLICT(run_id) DO UPDATE SET codec=excluded.codec,payload=excluded.payload,
		original_size=excluded.original_size,checksum=excluded.checksum,updated_at=excluded.updated_at`,
		runID, compressed, originalSize, checksum, now, now)
	if err != nil {
		return fmt.Errorf("save JavaScript run payload: %w", err)
	}
	return nil
}

func decodeProjectJSPayload(codec string, compressed []byte, originalSize int, checksum string) (json.RawMessage, error) {
	if codec != "gzip-json" {
		return nil, fmt.Errorf("unsupported JavaScript run payload codec %q", codec)
	}
	if originalSize < 0 || uint64(originalSize) >= uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("JavaScript run payload size is invalid")
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("open JavaScript run payload: %w", err)
	}
	// Bound decompression by the actual persisted length, rather than a
	// fixed ceiling. A corrupted row cannot expand beyond that expectation.
	decoded, readErr := io.ReadAll(io.LimitReader(reader, int64(originalSize)+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, fmt.Errorf("decompress JavaScript run payload: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close JavaScript run payload: %w", closeErr)
	}
	if len(decoded) != originalSize {
		return nil, fmt.Errorf("JavaScript run payload expanded size mismatch")
	}
	if checksum != "" {
		digest := sha256.Sum256(decoded)
		if !strings.EqualFold(checksum, hex.EncodeToString(digest[:])) {
			return nil, fmt.Errorf("JavaScript run payload checksum mismatch")
		}
	}
	if !json.Valid(decoded) {
		return nil, fmt.Errorf("stored JavaScript run payload is not valid JSON")
	}
	return json.RawMessage(decoded), nil
}

func loadProjectJSRunPayloadDB(db projectJSQueryRower, runID int) (json.RawMessage, error) {
	var codec, checksum string
	var payload []byte
	var originalSize int
	err := db.QueryRow(`SELECT codec,payload,original_size,checksum FROM project_js_run_payloads WHERE run_id=?`, runID).
		Scan(&codec, &payload, &originalSize, &checksum)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProjectJSRunPayloadNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load JavaScript run payload: %w", err)
	}
	return decodeProjectJSPayload(codec, payload, originalSize, checksum)
}

func SaveProjectJSRunPayload(projectID, runID int, payload json.RawMessage) error {
	compressed, checksum, err := compressProjectJSPayload(payload)
	if err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin save JavaScript run payload: %w", err)
	}
	defer tx.Rollback()
	if err := lockProjectJSRunForWrite(tx, projectID, runID); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := saveEncodedProjectJSRunPayloadTx(tx, runID, compressed, len(payload), checksum, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE project_js_runs SET result='',updated_at=? WHERE id=?`, now, runID); err != nil {
		return fmt.Errorf("link JavaScript run payload: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit JavaScript run payload: %w", err)
	}
	return nil
}

func LoadProjectJSRunPayload(projectID, runID int) (json.RawMessage, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return nil, err
	}
	payload, err := loadProjectJSRunPayloadDB(db, runID)
	if err == nil {
		return payload, nil
	}
	if !errors.Is(err, ErrProjectJSRunPayloadNotFound) {
		return nil, err
	}
	// Older runs may still keep a small JSON result inline. Expose it through
	// the payload API as a compatibility fallback.
	var inline string
	if scanErr := db.QueryRow(`SELECT result FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID).Scan(&inline); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return nil, ErrProjectJSRunNotFound
		}
		return nil, fmt.Errorf("load inline JavaScript run result: %w", scanErr)
	}
	if strings.TrimSpace(inline) == "" {
		return nil, ErrProjectJSRunPayloadNotFound
	}
	if !json.Valid([]byte(inline)) {
		return nil, fmt.Errorf("inline JavaScript run result is not valid JSON")
	}
	return json.RawMessage(inline), nil
}

func UpdateProjectJSRunProgress(projectID, runID, completed, total int, currentURL string) (ProjectJSRun, error) {
	if completed < 0 || total < 0 || (total > 0 && completed > total) {
		return ProjectJSRun{}, fmt.Errorf("invalid JavaScript run progress")
	}
	var err error
	if currentURL, err = cleanText("JavaScript run current URL", currentURL, 8192); err != nil {
		return ProjectJSRun{}, err
	}
	db, err := openDB()
	if err != nil {
		return ProjectJSRun{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return ProjectJSRun{}, fmt.Errorf("begin update JavaScript run progress: %w", err)
	}
	defer tx.Rollback()
	if err := lockProjectJSRunForWrite(tx, projectID, runID); err != nil {
		return ProjectJSRun{}, err
	}
	var status string
	var previousCompleted, previousTotal int
	if err := tx.QueryRow(`SELECT status,progress_completed,progress_total FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID).
		Scan(&status, &previousCompleted, &previousTotal); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProjectJSRun{}, ErrProjectJSRunNotFound
		}
		return ProjectJSRun{}, fmt.Errorf("read JavaScript run progress: %w", err)
	}
	if status != "queued" && status != "running" {
		// A late callback from a worker must never mutate a terminal run.
		return scanProjectJSRun(tx.QueryRow(`SELECT id,project_id,name,seeds,config,result,status,error,
			progress_completed,progress_total,current_url,started_at,finished_at,retry_of,attempt,
			trigger_type,source_run_id,batch_index,created_at,updated_at FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID), true)
	}
	if completed < previousCompleted {
		completed = previousCompleted
	}
	if total < previousTotal {
		total = previousTotal
	}
	if total > 0 && completed > total {
		completed = total
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(`UPDATE project_js_runs SET progress_completed=?,progress_total=?,current_url=?,updated_at=?
		WHERE id=? AND project_id=? AND status IN ('queued','running')`, completed, total, currentURL, now, runID, projectID)
	if err != nil {
		return ProjectJSRun{}, fmt.Errorf("update JavaScript run progress: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ProjectJSRun{}, ErrProjectJSRunNotFound
	}
	if err := tx.Commit(); err != nil {
		return ProjectJSRun{}, fmt.Errorf("commit JavaScript run progress: %w", err)
	}
	return GetProjectJSRun(projectID, runID)
}

func ListRecoverableProjectJSRuns() ([]ProjectJSRun, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id,project_id,name,seeds,config,status,error,progress_completed,
		progress_total,current_url,started_at,finished_at,retry_of,attempt,trigger_type,source_run_id,batch_index,created_at,updated_at
		FROM project_js_runs WHERE status IN ('queued','running') ORDER BY created_at,id`)
	if err != nil {
		return nil, fmt.Errorf("list recoverable JavaScript runs: %w", err)
	}
	defer rows.Close()
	items := make([]ProjectJSRun, 0)
	for rows.Next() {
		run, err := scanProjectJSRun(rows, false)
		if err != nil {
			return nil, fmt.Errorf("scan recoverable JavaScript run: %w", err)
		}
		items = append(items, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate recoverable JavaScript runs: %w", err)
	}
	return items, nil
}

func SaveProjectJSPageCheckpoint(projectID, runID int, pageURL string, checkpoint json.RawMessage) error {
	var err error
	if pageURL, err = cleanSingleLine("JavaScript checkpoint page URL", pageURL, 8192); err != nil {
		return err
	}
	if !json.Valid(checkpoint) {
		return fmt.Errorf("JavaScript page checkpoint must be valid JSON")
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin save JavaScript page checkpoint: %w", err)
	}
	defer tx.Rollback()
	if err := lockProjectJSRunForWrite(tx, projectID, runID); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = tx.Exec(`INSERT INTO project_js_page_checkpoints(run_id,page_url,checkpoint,created_at,updated_at)
		VALUES(?,?,?,?,?) ON CONFLICT(run_id,page_url) DO UPDATE SET checkpoint=excluded.checkpoint,
		updated_at=excluded.updated_at`, runID, pageURL, string(checkpoint), now, now)
	if err != nil {
		return fmt.Errorf("save JavaScript page checkpoint: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit JavaScript page checkpoint: %w", err)
	}
	return nil
}

func scanProjectJSPageCheckpoint(row interface{ Scan(...any) error }) (ProjectJSPageCheckpoint, error) {
	var item ProjectJSPageCheckpoint
	var checkpoint, createdAt, updatedAt string
	if err := row.Scan(&item.RunID, &item.PageURL, &checkpoint, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return item, ErrProjectJSCheckpointNotFound
		}
		return item, err
	}
	if !json.Valid([]byte(checkpoint)) {
		return item, fmt.Errorf("stored JavaScript page checkpoint is invalid")
	}
	item.Checkpoint = json.RawMessage(checkpoint)
	item.CreatedAt = parseDBTime(createdAt)
	item.UpdatedAt = parseDBTime(updatedAt)
	return item, nil
}

func LoadProjectJSPageCheckpoint(projectID, runID int, pageURL string) (ProjectJSPageCheckpoint, error) {
	db, err := openDB()
	if err != nil {
		return ProjectJSPageCheckpoint{}, err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return ProjectJSPageCheckpoint{}, err
	}
	return scanProjectJSPageCheckpoint(db.QueryRow(`SELECT run_id,page_url,checkpoint,created_at,updated_at
		FROM project_js_page_checkpoints WHERE run_id=? AND page_url=?`, runID, strings.TrimSpace(pageURL)))
}

// VisitProjectJSPageCheckpoints releases each read cursor before decoding or
// invoking a callback. Memory and SQLite read locks are bounded by one batch.
func VisitProjectJSPageCheckpoints(projectID, runID int, visit func(ProjectJSPageCheckpoint) error) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return err
	}
	after := ""
	for {
		rows, err := db.Query(`SELECT run_id,page_url,checkpoint,created_at,updated_at
   FROM project_js_page_checkpoints WHERE run_id=? AND page_url>? ORDER BY page_url LIMIT 64`, runID, after)
		if err != nil {
			return fmt.Errorf("read checkpoint batch: %w", err)
		}
		batch := make([]ProjectJSPageCheckpoint, 0, 64)
		for rows.Next() {
			item, scanErr := scanProjectJSPageCheckpoint(rows)
			if scanErr != nil {
				rows.Close()
				return scanErr
			}
			batch = append(batch, item)
		}
		readErr := rows.Err()
		rows.Close()
		if readErr != nil {
			return readErr
		}
		if len(batch) == 0 {
			return nil
		}
		for _, item := range batch {
			if err := visit(item); err != nil {
				return err
			}
		}
		after = batch[len(batch)-1].PageURL
	}
}

func ListProjectJSPageCheckpoints(projectID, runID int) ([]ProjectJSPageCheckpoint, error) {
	items := make([]ProjectJSPageCheckpoint, 0)
	err := VisitProjectJSPageCheckpoints(projectID, runID, func(item ProjectJSPageCheckpoint) error {
		items = append(items, item)
		return nil
	})
	return items, err
}

func normalizedStringSlice(values []string, maxValue int) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if len(value) > maxValue || strings.IndexByte(value, 0) >= 0 {
			return nil, fmt.Errorf("structured JavaScript value exceeds %d bytes", maxValue)
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func stringSliceJSON(values []string, maxValue int) (string, []string, error) {
	values, err := normalizedStringSlice(values, maxValue)
	if err != nil {
		return "", nil, err
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return "", nil, fmt.Errorf("marshal structured JavaScript values: %w", err)
	}
	if len(encoded) > maxInlineProjectJSRunResult {
		return "", nil, fmt.Errorf("structured JavaScript values exceed %d bytes", maxInlineProjectJSRunResult)
	}
	return string(encoded), values, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func projectJSFindingKey(item ProjectJSFinding) string {
	value := strings.Join([]string{item.SourceURL, item.Engine, item.Type, item.RuleKey, item.Group,
		item.Rule, item.DisplayValue, item.Method, item.Scope}, "\x00")
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

// ReplaceProjectJSStructuredResult replaces all queryable result rows in one
// transaction. Resume checkpoints are intentionally retained separately.
func ReplaceProjectJSStructuredResult(projectID, runID int, result ProjectJSStructuredResult) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin replace structured JavaScript result: %w", err)
	}
	defer tx.Rollback()
	if err := lockProjectJSRunForWrite(tx, projectID, runID); err != nil {
		return err
	}
	if err := replaceProjectJSStructuredResultTx(tx, runID, result); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`UPDATE project_js_runs SET updated_at=? WHERE id=?`, now, runID); err != nil {
		return fmt.Errorf("touch JavaScript run: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit structured JavaScript result: %w", err)
	}
	return nil
}

func replaceProjectJSStructuredResultTx(tx *sql.Tx, runID int, result ProjectJSStructuredResult) error {
	for _, table := range []string{"project_js_pages", "project_js_files", "project_js_inline_scripts", "project_js_routes",
		"project_js_source_maps", "project_js_parameters", "project_js_findings"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE run_id=?`, runID); err != nil {
			return fmt.Errorf("clear %s: %w", table, err)
		}
	}
	if err := insertProjectJSPages(tx, runID, result.Pages); err != nil {
		return err
	}
	if err := insertProjectJSFiles(tx, runID, result.Files); err != nil {
		return err
	}
	if err := insertProjectJSInlineScripts(tx, runID, result.InlineScripts); err != nil {
		return err
	}
	if err := insertProjectJSRoutes(tx, runID, result.Routes); err != nil {
		return err
	}
	if err := insertProjectJSSourceMaps(tx, runID, result.SourceMaps); err != nil {
		return err
	}
	if err := insertProjectJSParameters(tx, runID, result.Parameters); err != nil {
		return err
	}
	if err := insertProjectJSFindings(tx, runID, result.Findings); err != nil {
		return err
	}
	return nil
}

// CompleteProjectJSRun atomically stores the compressed full result, replaces
// queryable rows, and moves the run to a terminal state. Successful runs no
// longer need resume checkpoints; failed and cancelled runs retain them.
func CompleteProjectJSRun(projectID, runID int, status, errorText string, payload json.RawMessage, result ProjectJSStructuredResult) (ProjectJSRun, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "done" && status != "failed" && status != "cancelled" {
		return ProjectJSRun{}, fmt.Errorf("invalid terminal JavaScript run status %q", status)
	}
	var err error
	if errorText, err = cleanText("JavaScript run error", errorText, 16*1024); err != nil {
		return ProjectJSRun{}, err
	}
	if len(payload) == 0 {
		payload, err = json.Marshal(result)
		if err != nil {
			return ProjectJSRun{}, fmt.Errorf("marshal empty JavaScript run result: %w", err)
		}
	}
	// Validate and compress before opening a write transaction. The helper is
	// called again inside the transaction, keeping validation work outside
	// SQLite's writer lock.
	compressed, checksum, err := compressProjectJSPayload(payload)
	if err != nil {
		return ProjectJSRun{}, err
	}
	db, err := openDB()
	if err != nil {
		return ProjectJSRun{}, err
	}
	defer db.Close()
	// Set-based publication avoids holding the main SQLite writer while Go
	// validates and inserts every individual finding into its indexes.
	staged := ""
	if len(result.Pages)+len(result.Files)+len(result.InlineScripts)+len(result.Routes)+len(result.SourceMaps)+len(result.Parameters)+len(result.Findings) > 10000 {
		var cleanup func()
		staged, cleanup, err = stageProjectJSStructuredResult(db, runID, result)
		if err != nil {
			return ProjectJSRun{}, err
		}
		defer cleanup()
		db.SetMaxOpenConns(1)
		// Keep the large unique indexes in cache during atomic publication;
		// SQLite's default 2 MiB cache otherwise repeatedly spills the same
		// index pages into WAL for every inserted finding.
		if _, err = db.Exec(`PRAGMA cache_size=-131072`); err != nil {
			return ProjectJSRun{}, err
		}
		if _, err = db.Exec(`ATTACH DATABASE ? AS js_publish`, staged); err != nil {
			return ProjectJSRun{}, err
		}
		defer db.Exec(`DETACH DATABASE js_publish`)
	}
	tx, err := db.Begin()
	if err != nil {
		return ProjectJSRun{}, fmt.Errorf("begin complete JavaScript run: %w", err)
	}
	defer tx.Rollback()
	if err := lockProjectJSRunForWrite(tx, projectID, runID); err != nil {
		return ProjectJSRun{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := saveEncodedProjectJSRunPayloadTx(tx, runID, compressed, len(payload), checksum, now); err != nil {
		return ProjectJSRun{}, err
	}
	var indexErr error
	if staged != "" {
		indexErr = copyProjectJSStructuredStage(tx, runID)
	} else {
		indexErr = replaceProjectJSStructuredResultTx(tx, runID, result)
	}
	if indexErr != nil {
		return ProjectJSRun{}, indexErr
	}
	var storedConfig string
	if err := tx.QueryRow(`SELECT config FROM project_js_runs WHERE id=?`, runID).Scan(&storedConfig); err != nil {
		return ProjectJSRun{}, err
	}
	var navigation struct {
		FollowDocumentLinks *bool `json:"follow_document_links"`
	}
	_ = json.Unmarshal([]byte(storedConfig), &navigation)
	// Resource-mode recovery may compact redundant navigation in memory.
	// Preserve the original durable observations for inspection and exports.
	retainCheckpoints := navigation.FollowDocumentLinks != nil && !*navigation.FollowDocumentLinks
	if status == "done" && !retainCheckpoints {
		if _, err := tx.Exec(`DELETE FROM project_js_page_checkpoints WHERE run_id=?`, runID); err != nil {
			return ProjectJSRun{}, fmt.Errorf("clear completed JavaScript checkpoints: %w", err)
		}
	}
	if _, err := tx.Exec(`UPDATE project_js_runs SET result='',status=?,error=?,
		started_at=COALESCE(started_at,?),
		current_url=CASE WHEN ?='done' THEN '' ELSE current_url END,
		progress_completed=CASE WHEN ?='done' AND progress_total>progress_completed THEN progress_total ELSE progress_completed END,
		finished_at=?,updated_at=? WHERE id=? AND project_id=?`, status, errorText, now, status,
		status, now, now, runID, projectID); err != nil {
		return ProjectJSRun{}, fmt.Errorf("finish JavaScript run: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return ProjectJSRun{}, fmt.Errorf("commit completed JavaScript run: %w", err)
	}
	if len(payload) > maxInlineProjectJSRunResult {
		return GetProjectJSRunMeta(projectID, runID)
	}
	return GetProjectJSRun(projectID, runID)
}

func DeleteProjectJSPageCheckpoints(projectID, runID int) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return err
	}
	if _, err := db.Exec(`DELETE FROM project_js_page_checkpoints WHERE run_id=?`, runID); err != nil {
		return fmt.Errorf("delete JavaScript page checkpoints: %w", err)
	}
	return nil
}

func insertProjectJSPages(tx *sql.Tx, runID int, items []ProjectJSPage) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_pages(run_id,url,source,depth,http_status,content_type,
		body_length,body_sha256,error,duration_ms) VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id,url) DO UPDATE SET source=excluded.source,depth=excluded.depth,
		http_status=excluded.http_status,content_type=excluded.content_type,body_length=excluded.body_length,
		body_sha256=excluded.body_sha256,error=excluded.error,duration_ms=excluded.duration_ms`)
	if err != nil {
		return fmt.Errorf("prepare JavaScript pages: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		urlValue, err := cleanSingleLine("JavaScript page URL", item.URL, 8192)
		if err != nil {
			return fmt.Errorf("page %d: %w", index, err)
		}
		source, err := cleanText("JavaScript page source", item.Source, 128)
		if err != nil {
			return fmt.Errorf("page %d: %w", index, err)
		}
		contentType, err := cleanText("JavaScript page content type", item.ContentType, 1024)
		if err != nil {
			return fmt.Errorf("page %d: %w", index, err)
		}
		bodyHash, err := cleanSingleLineOptional("JavaScript page hash", item.BodySHA256, 128)
		if err != nil {
			return fmt.Errorf("page %d: %w", index, err)
		}
		errText, err := cleanText("JavaScript page error", item.Error, 16384)
		if err != nil {
			return fmt.Errorf("page %d: %w", index, err)
		}
		if item.Depth < 0 || item.BodyLength < 0 || item.DurationMS < 0 {
			return fmt.Errorf("page %d has negative metrics", index)
		}
		if _, err := stmt.Exec(runID, urlValue, source, item.Depth, item.HTTPStatus, contentType,
			item.BodyLength, bodyHash, errText, item.DurationMS); err != nil {
			return fmt.Errorf("insert JavaScript page %d: %w", index, err)
		}
	}
	return nil
}

func cleanSingleLineOptional(label, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	return cleanSingleLine(label, value, max)
}

func insertProjectJSFiles(tx *sql.Tx, runID int, items []ProjectJSFile) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_files(run_id,url,source,depth,http_status,content_type,
		body_length,body_sha256,source_map_url,endpoint_count,builtin_matches,hae_matches,reference_count,
		is_key,key_score,reasons) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id,url) DO UPDATE SET source=excluded.source,depth=excluded.depth,
		http_status=excluded.http_status,content_type=excluded.content_type,body_length=excluded.body_length,
		body_sha256=excluded.body_sha256,source_map_url=excluded.source_map_url,
		endpoint_count=excluded.endpoint_count,builtin_matches=excluded.builtin_matches,
		hae_matches=excluded.hae_matches,reference_count=excluded.reference_count,is_key=excluded.is_key,
		key_score=excluded.key_score,reasons=excluded.reasons`)
	if err != nil {
		return fmt.Errorf("prepare JavaScript files: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		urlValue, err := cleanSingleLine("JavaScript file URL", item.URL, 8192)
		if err != nil {
			return fmt.Errorf("file %d: %w", index, err)
		}
		source, err := cleanText("JavaScript file source", item.Source, 128)
		if err != nil {
			return fmt.Errorf("file %d: %w", index, err)
		}
		contentType, err := cleanText("JavaScript file content type", item.ContentType, 1024)
		if err != nil {
			return fmt.Errorf("file %d: %w", index, err)
		}
		bodyHash, err := cleanSingleLineOptional("JavaScript file hash", item.BodySHA256, 128)
		if err != nil {
			return fmt.Errorf("file %d: %w", index, err)
		}
		sourceMapURL, err := cleanText("JavaScript source map URL", item.SourceMapURL, 8192)
		if err != nil {
			return fmt.Errorf("file %d: %w", index, err)
		}
		reasonsJSON, _, err := stringSliceJSON(item.Reasons, 256)
		if err != nil {
			return fmt.Errorf("file %d reasons: %w", index, err)
		}
		if item.Depth < 0 || item.BodyLength < 0 || item.EndpointCount < 0 || item.BuiltinMatches < 0 ||
			item.HaEMatches < 0 || item.ReferenceCount < 0 {
			return fmt.Errorf("file %d has negative metrics", index)
		}
		if _, err := stmt.Exec(runID, urlValue, source, item.Depth, item.HTTPStatus, contentType, item.BodyLength,
			bodyHash, sourceMapURL, item.EndpointCount, item.BuiltinMatches, item.HaEMatches, item.ReferenceCount,
			boolInt(item.IsKey), item.KeyScore, reasonsJSON); err != nil {
			return fmt.Errorf("insert JavaScript file %d: %w", index, err)
		}
	}
	return nil
}

func insertProjectJSInlineScripts(tx *sql.Tx, runID int, items []ProjectJSInlineScript) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_inline_scripts(
		run_id,page_url,script_index,type,body_length,body_sha256,endpoint_count,
		builtin_matches,hae_matches,is_key,key_score,reasons) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id,page_url,script_index) DO UPDATE SET type=excluded.type,
		body_length=excluded.body_length,body_sha256=excluded.body_sha256,
		endpoint_count=excluded.endpoint_count,builtin_matches=excluded.builtin_matches,
		hae_matches=excluded.hae_matches,is_key=excluded.is_key,key_score=excluded.key_score,
		reasons=excluded.reasons`)
	if err != nil {
		return fmt.Errorf("prepare inline JavaScript scripts: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		pageURL, err := cleanSingleLine("inline JavaScript page URL", item.PageURL, 8192)
		if err != nil {
			return fmt.Errorf("inline script %d: %w", index, err)
		}
		typeName, err := cleanSingleLineOptional("inline JavaScript type", item.Type, 128)
		if err != nil {
			return fmt.Errorf("inline script %d: %w", index, err)
		}
		if typeName == "" {
			typeName = "classic"
		}
		bodyHash, err := cleanSingleLineOptional("inline JavaScript hash", item.BodySHA256, 128)
		if err != nil {
			return fmt.Errorf("inline script %d: %w", index, err)
		}
		reasonsJSON, _, err := stringSliceJSON(item.Reasons, 256)
		if err != nil {
			return fmt.Errorf("inline script %d reasons: %w", index, err)
		}
		if item.ScriptIndex < 0 || item.BodyLength < 0 || item.EndpointCount < 0 ||
			item.BuiltinMatches < 0 || item.HaEMatches < 0 {
			return fmt.Errorf("inline script %d has negative metrics", index)
		}
		if _, err := stmt.Exec(runID, pageURL, item.ScriptIndex, typeName, item.BodyLength,
			bodyHash, item.EndpointCount, item.BuiltinMatches, item.HaEMatches,
			boolInt(item.IsKey), item.KeyScore, reasonsJSON); err != nil {
			return fmt.Errorf("insert inline JavaScript script %d: %w", index, err)
		}
	}
	return nil
}

func insertProjectJSRoutes(tx *sql.Tx, runID int, items []ProjectJSRoute) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_routes(run_id,value,kind,methods,sources,rules,parameters)
		VALUES(?,?,?,?,?,?,?) ON CONFLICT(run_id,value) DO UPDATE SET kind=excluded.kind,
		methods=excluded.methods,sources=excluded.sources,rules=excluded.rules,parameters=excluded.parameters`)
	if err != nil {
		return fmt.Errorf("prepare JavaScript routes: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		value, err := cleanSingleLine("JavaScript route", item.Value, 8192)
		if err != nil {
			return fmt.Errorf("route %d: %w", index, err)
		}
		kind, err := cleanSingleLineOptional("JavaScript route kind", item.Kind, 64)
		if err != nil {
			return fmt.Errorf("route %d: %w", index, err)
		}
		if kind == "" {
			kind = "url"
		}
		methodsJSON, _, err := stringSliceJSON(item.Methods, 32)
		if err != nil {
			return fmt.Errorf("route %d methods: %w", index, err)
		}
		sourcesJSON, _, err := stringSliceJSON(item.Sources, 8192)
		if err != nil {
			return fmt.Errorf("route %d sources: %w", index, err)
		}
		rulesJSON, _, err := stringSliceJSON(item.Rules, 1024)
		if err != nil {
			return fmt.Errorf("route %d rules: %w", index, err)
		}
		parametersJSON, _, err := stringSliceJSON(item.Parameters, 2048)
		if err != nil {
			return fmt.Errorf("route %d parameters: %w", index, err)
		}
		if _, err := stmt.Exec(runID, value, kind, methodsJSON, sourcesJSON, rulesJSON, parametersJSON); err != nil {
			return fmt.Errorf("insert JavaScript route %d: %w", index, err)
		}
	}
	return nil
}

func insertProjectJSSourceMaps(tx *sql.Tx, runID int, items []ProjectJSSourceMap) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_source_maps(run_id,url,version,file,sources,has_content,
		bytes_recovered,secrets_in_content) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id,url) DO UPDATE SET version=excluded.version,file=excluded.file,
		sources=excluded.sources,has_content=excluded.has_content,bytes_recovered=excluded.bytes_recovered,
		secrets_in_content=excluded.secrets_in_content`)
	if err != nil {
		return fmt.Errorf("prepare JavaScript source maps: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		urlValue, err := cleanSingleLine("JavaScript source map URL", item.URL, 8192)
		if err != nil {
			return fmt.Errorf("source map %d: %w", index, err)
		}
		file, err := cleanText("JavaScript source map file", item.File, 8192)
		if err != nil {
			return fmt.Errorf("source map %d: %w", index, err)
		}
		sourcesJSON, _, err := stringSliceJSON(item.Sources, 8192)
		if err != nil {
			return fmt.Errorf("source map %d sources: %w", index, err)
		}
		if item.Version < 0 || item.BytesRecovered < 0 || item.SecretsInContent < 0 {
			return fmt.Errorf("source map %d has negative metrics", index)
		}
		if _, err := stmt.Exec(runID, urlValue, item.Version, file, sourcesJSON, boolInt(item.HasContent),
			item.BytesRecovered, item.SecretsInContent); err != nil {
			return fmt.Errorf("insert JavaScript source map %d: %w", index, err)
		}
	}
	return nil
}

func insertProjectJSParameters(tx *sql.Tx, runID int, items []ProjectJSParameter) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_parameters(run_id,name,scope,owner) VALUES(?,?,?,?)
		ON CONFLICT(run_id,name,scope,owner) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("prepare JavaScript parameters: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		name, err := cleanSingleLine("JavaScript parameter", item.Name, 2048)
		if err != nil {
			return fmt.Errorf("parameter %d: %w", index, err)
		}
		scope, err := cleanSingleLineOptional("JavaScript parameter scope", item.Scope, 64)
		if err != nil {
			return fmt.Errorf("parameter %d: %w", index, err)
		}
		if scope == "" {
			scope = "global"
		}
		owner, err := cleanText("JavaScript parameter owner", item.Owner, 8192)
		if err != nil {
			return fmt.Errorf("parameter %d: %w", index, err)
		}
		if _, err := stmt.Exec(runID, name, scope, owner); err != nil {
			return fmt.Errorf("insert JavaScript parameter %d: %w", index, err)
		}
	}
	return nil
}

func insertProjectJSFindings(tx *sql.Tx, runID int, items []ProjectJSFinding) error {
	stmt, err := tx.Prepare(`INSERT INTO project_js_findings(run_id,finding_key,source_url,engine,type,
		rule_key,group_name,rule_name,display_value,severity,method,scope,protected)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(run_id,finding_key) DO UPDATE SET
		severity=excluded.severity,protected=excluded.protected`)
	if err != nil {
		return fmt.Errorf("prepare JavaScript findings: %w", err)
	}
	defer stmt.Close()
	for index, item := range items {
		item.Engine = strings.ToLower(strings.TrimSpace(item.Engine))
		if item.Engine != "builtin" && item.Engine != "hae" {
			return fmt.Errorf("finding %d has invalid engine %q", index, item.Engine)
		}
		// A match may include a binary separator. Preserve it visibly in the
		// queryable display field; the JSON run payload retains the original.
		// Protected values must be replaced before validating their contents.
		if item.Protected {
			item.DisplayValue = "[受保护的匹配值]"
		} else {
			item.DisplayValue = strings.ReplaceAll(item.DisplayValue, "\x00", `\u0000`)
		}
		item.DisplayValue = LimitJSFindingValue(item.DisplayValue)
		fields := []*string{&item.SourceURL, &item.Type, &item.RuleKey, &item.Group, &item.Rule,
			&item.DisplayValue, &item.Severity, &item.Method, &item.Scope}
		// Oversized matches are shortened individually, without rejecting the
		// whole transaction. Their original values remain in the run payload.
		limits := []int{8192, 128, 1024, 1024, 1024, MaxJSFindingValueBytes, 64, 32, 128}
		for fieldIndex := range fields {
			clean, err := cleanText("JavaScript finding field", *fields[fieldIndex], limits[fieldIndex])
			if err != nil {
				return fmt.Errorf("finding %d: %w", index, err)
			}
			*fields[fieldIndex] = clean
		}
		key := projectJSFindingKey(item)
		if _, err := stmt.Exec(runID, key, item.SourceURL, item.Engine, item.Type, item.RuleKey, item.Group,
			item.Rule, item.DisplayValue, item.Severity, item.Method, item.Scope, boolInt(item.Protected)); err != nil {
			return fmt.Errorf("insert JavaScript finding %d: %w", index, err)
		}
	}
	return nil
}

func decodeStringSlice(value string) ([]string, error) {
	var out []string
	if err := json.Unmarshal([]byte(value), &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func scanProjectJSFile(row interface{ Scan(...any) error }) (ProjectJSFile, error) {
	var item ProjectJSFile
	var isKey int
	var reasons string
	if err := row.Scan(&item.ID, &item.RunID, &item.URL, &item.Source, &item.Depth, &item.HTTPStatus,
		&item.ContentType, &item.BodyLength, &item.BodySHA256, &item.SourceMapURL, &item.EndpointCount,
		&item.BuiltinMatches, &item.HaEMatches, &item.ReferenceCount, &isKey, &item.KeyScore, &reasons); err != nil {
		return item, err
	}
	item.IsKey = isKey != 0
	var err error
	item.Reasons, err = decodeStringSlice(reasons)
	return item, err
}

func scanProjectJSInlineScript(row interface{ Scan(...any) error }) (ProjectJSInlineScript, error) {
	var item ProjectJSInlineScript
	var isKey int
	var reasons string
	if err := row.Scan(&item.ID, &item.RunID, &item.PageURL, &item.ScriptIndex, &item.Type,
		&item.BodyLength, &item.BodySHA256, &item.EndpointCount, &item.BuiltinMatches,
		&item.HaEMatches, &isKey, &item.KeyScore, &reasons); err != nil {
		return item, err
	}
	item.IsKey = isKey != 0
	var err error
	item.Reasons, err = decodeStringSlice(reasons)
	return item, err
}

func scanProjectJSRoute(row interface{ Scan(...any) error }) (ProjectJSRoute, error) {
	var item ProjectJSRoute
	var methods, sources, rules, parameters string
	if err := row.Scan(&item.ID, &item.RunID, &item.Value, &item.Kind, &methods, &sources, &rules, &parameters); err != nil {
		return item, err
	}
	var err error
	if item.Methods, err = decodeStringSlice(methods); err != nil {
		return item, err
	}
	if item.Sources, err = decodeStringSlice(sources); err != nil {
		return item, err
	}
	if item.Rules, err = decodeStringSlice(rules); err != nil {
		return item, err
	}
	item.Parameters, err = decodeStringSlice(parameters)
	return item, err
}

func totalPages(total, pageSize int) int {
	if total == 0 {
		return 0
	}
	return (total + pageSize - 1) / pageSize
}

func ListProjectJSFiles(projectID, runID, page, pageSize int) (ProjectJSFilePage, error) {
	page, pageSize = normalizePage(page, pageSize)
	db, err := openDB()
	if err != nil {
		return ProjectJSFilePage{}, err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return ProjectJSFilePage{}, err
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM project_js_files WHERE run_id=?`, runID).Scan(&total); err != nil {
		return ProjectJSFilePage{}, fmt.Errorf("count JavaScript files: %w", err)
	}
	rows, err := db.Query(`SELECT id,run_id,url,source,depth,http_status,content_type,body_length,
		body_sha256,source_map_url,endpoint_count,builtin_matches,hae_matches,reference_count,is_key,key_score,reasons
		FROM project_js_files WHERE run_id=? ORDER BY url LIMIT ? OFFSET ?`, runID, pageSize, (page-1)*pageSize)
	if err != nil {
		return ProjectJSFilePage{}, fmt.Errorf("list JavaScript files: %w", err)
	}
	defer rows.Close()
	items := make([]ProjectJSFile, 0, pageSize)
	for rows.Next() {
		item, err := scanProjectJSFile(rows)
		if err != nil {
			return ProjectJSFilePage{}, fmt.Errorf("scan JavaScript file: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return ProjectJSFilePage{}, fmt.Errorf("iterate JavaScript files: %w", err)
	}
	return ProjectJSFilePage{Items: items, Page: page, PageSize: pageSize, Total: total,
		TotalPages: totalPages(total, pageSize)}, nil
}

// ListProjectJSInlineScripts returns body-free inline script metadata in a
// bounded page, validating the project/run ownership before querying rows.
func ListProjectJSInlineScripts(projectID, runID, page, pageSize int) (ProjectJSInlineScriptPage, error) {
	page, pageSize = normalizePage(page, pageSize)
	db, err := openDB()
	if err != nil {
		return ProjectJSInlineScriptPage{}, err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return ProjectJSInlineScriptPage{}, err
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM project_js_inline_scripts WHERE run_id=?`, runID).Scan(&total); err != nil {
		return ProjectJSInlineScriptPage{}, fmt.Errorf("count inline JavaScript scripts: %w", err)
	}
	rows, err := db.Query(`SELECT id,run_id,page_url,script_index,type,body_length,body_sha256,
		endpoint_count,builtin_matches,hae_matches,is_key,key_score,reasons
		FROM project_js_inline_scripts WHERE run_id=?
		ORDER BY is_key DESC,key_score DESC,page_url,script_index LIMIT ? OFFSET ?`, runID, pageSize, (page-1)*pageSize)
	if err != nil {
		return ProjectJSInlineScriptPage{}, fmt.Errorf("list inline JavaScript scripts: %w", err)
	}
	defer rows.Close()
	items := make([]ProjectJSInlineScript, 0, pageSize)
	for rows.Next() {
		item, scanErr := scanProjectJSInlineScript(rows)
		if scanErr != nil {
			return ProjectJSInlineScriptPage{}, fmt.Errorf("scan inline JavaScript script: %w", scanErr)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return ProjectJSInlineScriptPage{}, fmt.Errorf("iterate inline JavaScript scripts: %w", err)
	}
	return ProjectJSInlineScriptPage{Items: items, Page: page, PageSize: pageSize, Total: total,
		TotalPages: totalPages(total, pageSize)}, nil
}

func ListProjectJSRoutes(projectID, runID, page, pageSize int) (ProjectJSRoutePage, error) {
	page, pageSize = normalizePage(page, pageSize)
	db, err := openDB()
	if err != nil {
		return ProjectJSRoutePage{}, err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, runID); err != nil {
		return ProjectJSRoutePage{}, err
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM project_js_routes WHERE run_id=?`, runID).Scan(&total); err != nil {
		return ProjectJSRoutePage{}, fmt.Errorf("count JavaScript routes: %w", err)
	}
	rows, err := db.Query(`SELECT id,run_id,value,kind,methods,sources,rules,parameters
		FROM project_js_routes WHERE run_id=? ORDER BY value,kind LIMIT ? OFFSET ?`, runID, pageSize, (page-1)*pageSize)
	if err != nil {
		return ProjectJSRoutePage{}, fmt.Errorf("list JavaScript routes: %w", err)
	}
	defer rows.Close()
	items := make([]ProjectJSRoute, 0, pageSize)
	for rows.Next() {
		item, err := scanProjectJSRoute(rows)
		if err != nil {
			return ProjectJSRoutePage{}, fmt.Errorf("scan JavaScript route: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return ProjectJSRoutePage{}, fmt.Errorf("iterate JavaScript routes: %w", err)
	}
	return ProjectJSRoutePage{Items: items, Page: page, PageSize: pageSize, Total: total,
		TotalPages: totalPages(total, pageSize)}, nil
}

type ProjectJSFileChange struct {
	Before        ProjectJSFile `json:"before"`
	After         ProjectJSFile `json:"after"`
	ChangedFields []string      `json:"changed_fields"`
}

type ProjectJSFileDiff struct {
	Added   []ProjectJSFile       `json:"added"`
	Removed []ProjectJSFile       `json:"removed"`
	Changed []ProjectJSFileChange `json:"changed"`
}

type ProjectJSInlineScriptChange struct {
	Before        ProjectJSInlineScript `json:"before"`
	After         ProjectJSInlineScript `json:"after"`
	ChangedFields []string              `json:"changed_fields"`
}

type ProjectJSInlineScriptDiff struct {
	Added   []ProjectJSInlineScript       `json:"added"`
	Removed []ProjectJSInlineScript       `json:"removed"`
	Changed []ProjectJSInlineScriptChange `json:"changed"`
}

type ProjectJSRouteChange struct {
	Before        ProjectJSRoute `json:"before"`
	After         ProjectJSRoute `json:"after"`
	ChangedFields []string       `json:"changed_fields"`
}

type ProjectJSRouteDiff struct {
	Added   []ProjectJSRoute       `json:"added"`
	Removed []ProjectJSRoute       `json:"removed"`
	Changed []ProjectJSRouteChange `json:"changed"`
}

type ProjectJSSourceMapChange struct {
	Before        ProjectJSSourceMap `json:"before"`
	After         ProjectJSSourceMap `json:"after"`
	ChangedFields []string           `json:"changed_fields"`
}

type ProjectJSSourceMapDiff struct {
	Added   []ProjectJSSourceMap       `json:"added"`
	Removed []ProjectJSSourceMap       `json:"removed"`
	Changed []ProjectJSSourceMapChange `json:"changed"`
}

type ProjectJSParameterDiff struct {
	Added   []ProjectJSParameter `json:"added"`
	Removed []ProjectJSParameter `json:"removed"`
}

type ProjectJSFindingDiff struct {
	Added   []ProjectJSFinding `json:"added"`
	Removed []ProjectJSFinding `json:"removed"`
}

type ProjectJSDiff struct {
	ProjectID     int                       `json:"project_id"`
	BaseRunID     int                       `json:"base_run_id"`
	TargetRunID   int                       `json:"target_run_id"`
	Files         ProjectJSFileDiff         `json:"files"`
	InlineScripts ProjectJSInlineScriptDiff `json:"inline_scripts"`
	Routes        ProjectJSRouteDiff        `json:"routes"`
	Parameters    ProjectJSParameterDiff    `json:"parameters"`
	SourceMaps    ProjectJSSourceMapDiff    `json:"source_maps"`
	Findings      ProjectJSFindingDiff      `json:"findings"`
}

func loadAllProjectJSFiles(db *sql.DB, runID int) ([]ProjectJSFile, error) {
	rows, err := db.Query(`SELECT id,run_id,url,source,depth,http_status,content_type,body_length,
		body_sha256,source_map_url,endpoint_count,builtin_matches,hae_matches,reference_count,is_key,key_score,reasons
		FROM project_js_files WHERE run_id=? ORDER BY url`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectJSFile, 0)
	for rows.Next() {
		item, err := scanProjectJSFile(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func loadAllProjectJSInlineScripts(db *sql.DB, runID int) ([]ProjectJSInlineScript, error) {
	rows, err := db.Query(`SELECT id,run_id,page_url,script_index,type,body_length,body_sha256,
		endpoint_count,builtin_matches,hae_matches,is_key,key_score,reasons
		FROM project_js_inline_scripts WHERE run_id=? ORDER BY page_url,script_index`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectJSInlineScript, 0)
	for rows.Next() {
		item, scanErr := scanProjectJSInlineScript(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func loadAllProjectJSRoutes(db *sql.DB, runID int) ([]ProjectJSRoute, error) {
	rows, err := db.Query(`SELECT id,run_id,value,kind,methods,sources,rules,parameters
		FROM project_js_routes WHERE run_id=? ORDER BY value,kind`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectJSRoute, 0)
	for rows.Next() {
		item, err := scanProjectJSRoute(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanProjectJSSourceMap(row interface{ Scan(...any) error }) (ProjectJSSourceMap, error) {
	var item ProjectJSSourceMap
	var sources string
	var hasContent int
	if err := row.Scan(&item.ID, &item.RunID, &item.URL, &item.Version, &item.File, &sources, &hasContent,
		&item.BytesRecovered, &item.SecretsInContent); err != nil {
		return item, err
	}
	item.HasContent = hasContent != 0
	var err error
	item.Sources, err = decodeStringSlice(sources)
	return item, err
}

func loadAllProjectJSSourceMaps(db *sql.DB, runID int) ([]ProjectJSSourceMap, error) {
	rows, err := db.Query(`SELECT id,run_id,url,version,file,sources,has_content,bytes_recovered,secrets_in_content
		FROM project_js_source_maps WHERE run_id=? ORDER BY url`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectJSSourceMap, 0)
	for rows.Next() {
		item, err := scanProjectJSSourceMap(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanProjectJSParameter(row interface{ Scan(...any) error }) (ProjectJSParameter, error) {
	var item ProjectJSParameter
	err := row.Scan(&item.ID, &item.RunID, &item.Name, &item.Scope, &item.Owner)
	return item, err
}

func loadAllProjectJSParameters(db *sql.DB, runID int) ([]ProjectJSParameter, error) {
	rows, err := db.Query(`SELECT id,run_id,name,scope,owner FROM project_js_parameters
		WHERE run_id=? ORDER BY name,scope,owner`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectJSParameter, 0)
	for rows.Next() {
		item, err := scanProjectJSParameter(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanProjectJSFinding(row interface{ Scan(...any) error }) (ProjectJSFinding, error) {
	var item ProjectJSFinding
	var protected int
	err := row.Scan(&item.ID, &item.RunID, &item.SourceURL, &item.Engine, &item.Type, &item.RuleKey,
		&item.Group, &item.Rule, &item.DisplayValue, &item.Severity, &item.Method, &item.Scope, &protected)
	item.Protected = protected != 0
	return item, err
}

func loadAllProjectJSFindings(db *sql.DB, runID int) ([]ProjectJSFinding, error) {
	rows, err := db.Query(`SELECT id,run_id,source_url,engine,type,rule_key,group_name,rule_name,
		display_value,severity,method,scope,protected FROM project_js_findings WHERE run_id=?
		ORDER BY engine,source_url,rule_key,rule_name,display_value,method`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectJSFinding, 0)
	for rows.Next() {
		item, err := scanProjectJSFinding(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func diffProjectJSFiles(before, after []ProjectJSFile) ProjectJSFileDiff {
	out := ProjectJSFileDiff{Added: []ProjectJSFile{}, Removed: []ProjectJSFile{}, Changed: []ProjectJSFileChange{}}
	left := make(map[string]ProjectJSFile, len(before))
	right := make(map[string]ProjectJSFile, len(after))
	for _, item := range before {
		left[item.URL] = item
	}
	for _, item := range after {
		right[item.URL] = item
	}
	for key, item := range left {
		candidate, ok := right[key]
		if !ok {
			out.Removed = append(out.Removed, item)
			continue
		}
		fields := make([]string, 0)
		if item.BodySHA256 != candidate.BodySHA256 {
			fields = append(fields, "body_sha256")
		}
		if item.KeyScore != candidate.KeyScore {
			fields = append(fields, "key_score")
		}
		if item.IsKey != candidate.IsKey {
			fields = append(fields, "is_key")
		}
		if item.SourceMapURL != candidate.SourceMapURL {
			fields = append(fields, "source_map_url")
		}
		if item.EndpointCount != candidate.EndpointCount {
			fields = append(fields, "endpoint_count")
		}
		if item.BuiltinMatches != candidate.BuiltinMatches {
			fields = append(fields, "builtin_matches")
		}
		if item.HaEMatches != candidate.HaEMatches {
			fields = append(fields, "hae_matches")
		}
		if item.HTTPStatus != candidate.HTTPStatus {
			fields = append(fields, "http_status")
		}
		if !equalStrings(item.Reasons, candidate.Reasons) {
			fields = append(fields, "reasons")
		}
		if len(fields) > 0 {
			out.Changed = append(out.Changed, ProjectJSFileChange{Before: item, After: candidate, ChangedFields: fields})
		}
	}
	for key, item := range right {
		if _, ok := left[key]; !ok {
			out.Added = append(out.Added, item)
		}
	}
	sort.Slice(out.Added, func(i, j int) bool { return out.Added[i].URL < out.Added[j].URL })
	sort.Slice(out.Removed, func(i, j int) bool { return out.Removed[i].URL < out.Removed[j].URL })
	sort.Slice(out.Changed, func(i, j int) bool { return out.Changed[i].After.URL < out.Changed[j].After.URL })
	return out
}

func inlineScriptDiffKey(item ProjectJSInlineScript) string {
	return item.PageURL + "\x00" + fmt.Sprintf("%d", item.ScriptIndex)
}

func diffProjectJSInlineScripts(before, after []ProjectJSInlineScript) ProjectJSInlineScriptDiff {
	out := ProjectJSInlineScriptDiff{Added: []ProjectJSInlineScript{}, Removed: []ProjectJSInlineScript{}, Changed: []ProjectJSInlineScriptChange{}}
	left := make(map[string]ProjectJSInlineScript, len(before))
	right := make(map[string]ProjectJSInlineScript, len(after))
	for _, item := range before {
		left[inlineScriptDiffKey(item)] = item
	}
	for _, item := range after {
		right[inlineScriptDiffKey(item)] = item
	}
	for key, item := range left {
		candidate, ok := right[key]
		if !ok {
			out.Removed = append(out.Removed, item)
			continue
		}
		fields := make([]string, 0, 8)
		if item.BodySHA256 != candidate.BodySHA256 {
			fields = append(fields, "body_sha256")
		}
		if item.BodyLength != candidate.BodyLength {
			fields = append(fields, "body_length")
		}
		if item.Type != candidate.Type {
			fields = append(fields, "type")
		}
		if item.EndpointCount != candidate.EndpointCount {
			fields = append(fields, "endpoint_count")
		}
		if item.BuiltinMatches != candidate.BuiltinMatches {
			fields = append(fields, "builtin_matches")
		}
		if item.HaEMatches != candidate.HaEMatches {
			fields = append(fields, "hae_matches")
		}
		if item.KeyScore != candidate.KeyScore {
			fields = append(fields, "key_score")
		}
		if item.IsKey != candidate.IsKey {
			fields = append(fields, "is_key")
		}
		if !equalStrings(item.Reasons, candidate.Reasons) {
			fields = append(fields, "reasons")
		}
		if len(fields) > 0 {
			out.Changed = append(out.Changed, ProjectJSInlineScriptChange{Before: item, After: candidate, ChangedFields: fields})
		}
	}
	for key, item := range right {
		if _, ok := left[key]; !ok {
			out.Added = append(out.Added, item)
		}
	}
	less := func(a, b ProjectJSInlineScript) bool {
		if a.PageURL != b.PageURL {
			return a.PageURL < b.PageURL
		}
		return a.ScriptIndex < b.ScriptIndex
	}
	sort.Slice(out.Added, func(i, j int) bool { return less(out.Added[i], out.Added[j]) })
	sort.Slice(out.Removed, func(i, j int) bool { return less(out.Removed[i], out.Removed[j]) })
	sort.Slice(out.Changed, func(i, j int) bool { return less(out.Changed[i].After, out.Changed[j].After) })
	return out
}

func diffProjectJSRoutes(before, after []ProjectJSRoute) ProjectJSRouteDiff {
	out := ProjectJSRouteDiff{Added: []ProjectJSRoute{}, Removed: []ProjectJSRoute{}, Changed: []ProjectJSRouteChange{}}
	left := make(map[string]ProjectJSRoute, len(before))
	right := make(map[string]ProjectJSRoute, len(after))
	for _, item := range before {
		left[item.Value] = item
	}
	for _, item := range after {
		right[item.Value] = item
	}
	for key, item := range left {
		candidate, ok := right[key]
		if !ok {
			out.Removed = append(out.Removed, item)
			continue
		}
		fields := make([]string, 0)
		if item.Kind != candidate.Kind {
			fields = append(fields, "kind")
		}
		if !equalStrings(item.Methods, candidate.Methods) {
			fields = append(fields, "methods")
		}
		if !equalStrings(item.Parameters, candidate.Parameters) {
			fields = append(fields, "parameters")
		}
		if !equalStrings(item.Sources, candidate.Sources) {
			fields = append(fields, "sources")
		}
		if !equalStrings(item.Rules, candidate.Rules) {
			fields = append(fields, "rules")
		}
		if len(fields) > 0 {
			out.Changed = append(out.Changed, ProjectJSRouteChange{Before: item, After: candidate, ChangedFields: fields})
		}
	}
	for key, item := range right {
		if _, ok := left[key]; !ok {
			out.Added = append(out.Added, item)
		}
	}
	sort.Slice(out.Added, func(i, j int) bool { return out.Added[i].Value < out.Added[j].Value })
	sort.Slice(out.Removed, func(i, j int) bool { return out.Removed[i].Value < out.Removed[j].Value })
	sort.Slice(out.Changed, func(i, j int) bool { return out.Changed[i].After.Value < out.Changed[j].After.Value })
	return out
}

func sourceMapComparable(item ProjectJSSourceMap) string {
	encoded, _ := json.Marshal(struct {
		Version                 int
		File                    string
		Sources                 []string
		HasContent              bool
		BytesRecovered, Secrets int
	}{item.Version, item.File, item.Sources, item.HasContent, item.BytesRecovered, item.SecretsInContent})
	return string(encoded)
}

func diffProjectJSSourceMaps(before, after []ProjectJSSourceMap) ProjectJSSourceMapDiff {
	out := ProjectJSSourceMapDiff{Added: []ProjectJSSourceMap{}, Removed: []ProjectJSSourceMap{}, Changed: []ProjectJSSourceMapChange{}}
	left := map[string]ProjectJSSourceMap{}
	right := map[string]ProjectJSSourceMap{}
	for _, item := range before {
		left[item.URL] = item
	}
	for _, item := range after {
		right[item.URL] = item
	}
	for key, item := range left {
		candidate, ok := right[key]
		if !ok {
			out.Removed = append(out.Removed, item)
			continue
		}
		if sourceMapComparable(item) != sourceMapComparable(candidate) {
			fields := []string{}
			if item.Version != candidate.Version {
				fields = append(fields, "version")
			}
			if item.File != candidate.File {
				fields = append(fields, "file")
			}
			if !equalStrings(item.Sources, candidate.Sources) {
				fields = append(fields, "sources")
			}
			if item.HasContent != candidate.HasContent {
				fields = append(fields, "has_content")
			}
			if item.BytesRecovered != candidate.BytesRecovered {
				fields = append(fields, "bytes_recovered")
			}
			if item.SecretsInContent != candidate.SecretsInContent {
				fields = append(fields, "secrets_in_content")
			}
			out.Changed = append(out.Changed, ProjectJSSourceMapChange{item, candidate, fields})
		}
	}
	for key, item := range right {
		if _, ok := left[key]; !ok {
			out.Added = append(out.Added, item)
		}
	}
	sort.Slice(out.Added, func(i, j int) bool { return out.Added[i].URL < out.Added[j].URL })
	sort.Slice(out.Removed, func(i, j int) bool { return out.Removed[i].URL < out.Removed[j].URL })
	sort.Slice(out.Changed, func(i, j int) bool { return out.Changed[i].After.URL < out.Changed[j].After.URL })
	return out
}

func parameterDiffKey(item ProjectJSParameter) string {
	return item.Name + "\x00" + item.Scope + "\x00" + item.Owner
}
func findingDiffKey(item ProjectJSFinding) string {
	return projectJSFindingKey(item) + "\x00" + item.Severity
}

func diffProjectJSParameters(before, after []ProjectJSParameter) ProjectJSParameterDiff {
	out := ProjectJSParameterDiff{Added: []ProjectJSParameter{}, Removed: []ProjectJSParameter{}}
	left := map[string]ProjectJSParameter{}
	right := map[string]ProjectJSParameter{}
	for _, item := range before {
		left[parameterDiffKey(item)] = item
	}
	for _, item := range after {
		right[parameterDiffKey(item)] = item
	}
	for key, item := range left {
		if _, ok := right[key]; !ok {
			out.Removed = append(out.Removed, item)
		}
	}
	for key, item := range right {
		if _, ok := left[key]; !ok {
			out.Added = append(out.Added, item)
		}
	}
	less := func(items []ProjectJSParameter, i, j int) bool {
		return parameterDiffKey(items[i]) < parameterDiffKey(items[j])
	}
	sort.Slice(out.Added, func(i, j int) bool { return less(out.Added, i, j) })
	sort.Slice(out.Removed, func(i, j int) bool { return less(out.Removed, i, j) })
	return out
}

func diffProjectJSFindings(before, after []ProjectJSFinding) ProjectJSFindingDiff {
	out := ProjectJSFindingDiff{Added: []ProjectJSFinding{}, Removed: []ProjectJSFinding{}}
	left := map[string]ProjectJSFinding{}
	right := map[string]ProjectJSFinding{}
	for _, item := range before {
		left[findingDiffKey(item)] = item
	}
	for _, item := range after {
		right[findingDiffKey(item)] = item
	}
	for key, item := range left {
		if _, ok := right[key]; !ok {
			out.Removed = append(out.Removed, item)
		}
	}
	for key, item := range right {
		if _, ok := left[key]; !ok {
			out.Added = append(out.Added, item)
		}
	}
	sort.Slice(out.Added, func(i, j int) bool { return findingDiffKey(out.Added[i]) < findingDiffKey(out.Added[j]) })
	sort.Slice(out.Removed, func(i, j int) bool { return findingDiffKey(out.Removed[i]) < findingDiffKey(out.Removed[j]) })
	return out
}

func DiffProjectJSRuns(projectID, baseRunID, targetRunID int) (ProjectJSDiff, error) {
	db, err := openDB()
	if err != nil {
		return ProjectJSDiff{}, err
	}
	defer db.Close()
	if err := ensureProjectJSRun(db, projectID, baseRunID); err != nil {
		return ProjectJSDiff{}, err
	}
	if err := ensureProjectJSRun(db, projectID, targetRunID); err != nil {
		return ProjectJSDiff{}, err
	}
	baseFiles, err := loadAllProjectJSFiles(db, baseRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load base JavaScript files: %w", err)
	}
	targetFiles, err := loadAllProjectJSFiles(db, targetRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load target JavaScript files: %w", err)
	}
	baseInlineScripts, err := loadAllProjectJSInlineScripts(db, baseRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load base inline JavaScript scripts: %w", err)
	}
	targetInlineScripts, err := loadAllProjectJSInlineScripts(db, targetRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load target inline JavaScript scripts: %w", err)
	}
	baseRoutes, err := loadAllProjectJSRoutes(db, baseRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load base JavaScript routes: %w", err)
	}
	targetRoutes, err := loadAllProjectJSRoutes(db, targetRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load target JavaScript routes: %w", err)
	}
	baseMaps, err := loadAllProjectJSSourceMaps(db, baseRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load base JavaScript source maps: %w", err)
	}
	targetMaps, err := loadAllProjectJSSourceMaps(db, targetRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load target JavaScript source maps: %w", err)
	}
	baseParams, err := loadAllProjectJSParameters(db, baseRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load base JavaScript parameters: %w", err)
	}
	targetParams, err := loadAllProjectJSParameters(db, targetRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load target JavaScript parameters: %w", err)
	}
	baseFindings, err := loadAllProjectJSFindings(db, baseRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load base JavaScript findings: %w", err)
	}
	targetFindings, err := loadAllProjectJSFindings(db, targetRunID)
	if err != nil {
		return ProjectJSDiff{}, fmt.Errorf("load target JavaScript findings: %w", err)
	}
	return ProjectJSDiff{ProjectID: projectID, BaseRunID: baseRunID, TargetRunID: targetRunID,
		Files:         diffProjectJSFiles(baseFiles, targetFiles),
		InlineScripts: diffProjectJSInlineScripts(baseInlineScripts, targetInlineScripts),
		Routes:        diffProjectJSRoutes(baseRoutes, targetRoutes), Parameters: diffProjectJSParameters(baseParams, targetParams),
		SourceMaps: diffProjectJSSourceMaps(baseMaps, targetMaps), Findings: diffProjectJSFindings(baseFindings, targetFindings)}, nil
}
