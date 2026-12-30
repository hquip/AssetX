package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hquip/agent_ai/pkg/models"
)

// DBPath SQLite 数据库路径
const DBPath = "data/sessions.db"

// Session 会话记录
type Session struct {
	ID         int       `json:"id"`
	ProjectID  *int      `json:"project_id,omitempty"`
	Name       string    `json:"name"`
	Query      string    `json:"query"`
	Targets    string    `json:"targets"`
	AssetCount int       `json:"asset_count"`
	Meta       string    `json:"meta"`
	Notes      string    `json:"notes"` // 用户自定义备注（red-team prep 之类）
	CreatedAt  time.Time `json:"created_at"`
}

// Project groups scopes, collection sessions, and passive JavaScript runs.
type Project struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Region      string    `json:"region"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ProjectScope struct {
	ID        int       `json:"id"`
	ProjectID int       `json:"project_id"`
	ScopeType string    `json:"scope_type"`
	Value     string    `json:"value"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

type ProjectPage struct {
	Items      []Project `json:"items"`
	Page       int       `json:"page"`
	PageSize   int       `json:"page_size"`
	Total      int       `json:"total"`
	TotalPages int       `json:"total_pages"`
}

type ProjectJSRun struct {
	ID                int        `json:"id"`
	ProjectID         int        `json:"project_id"`
	Name              string     `json:"name"`
	Seeds             string     `json:"seeds"`
	Config            string     `json:"config"`
	Result            string     `json:"result,omitempty"`
	Status            string     `json:"status"`
	Error             string     `json:"error,omitempty"`
	ProgressCompleted int        `json:"progress_completed"`
	ProgressTotal     int        `json:"progress_total"`
	CurrentURL        string     `json:"current_url,omitempty"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
	RetryOf           *int       `json:"retry_of,omitempty"`
	Attempt           int        `json:"attempt"`
	Trigger           string     `json:"trigger"`
	SourceRunID       string     `json:"source_run_id,omitempty"`
	BatchIndex        int        `json:"batch_index"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

var (
	ErrProjectNotFound             = errors.New("project not found")
	ErrProjectScopeNotFound        = errors.New("project scope not found")
	ErrProjectScopeExists          = errors.New("project scope already exists")
	ErrProjectJSRunNotFound        = errors.New("project JavaScript run not found")
	ErrProjectJSRunPayloadNotFound = errors.New("project JavaScript run payload not found")
	ErrProjectJSCheckpointNotFound = errors.New("project JavaScript page checkpoint not found")
)

// SessionPage is the bounded history response used by the dashboard.
type SessionPage struct {
	Items      []Session `json:"items"`
	Page       int       `json:"page"`
	PageSize   int       `json:"page_size"`
	Total      int       `json:"total"`
	TotalPages int       `json:"total_pages"`
}

type CheckpointSourceState struct {
	Status      string `json:"status,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Count       int    `json:"count"`
	Error       string `json:"error,omitempty"`
	Retryable   bool   `json:"retryable,omitempty"`
	Target      string `json:"target,omitempty"`
	Fingerprint string `json:"config_fingerprint,omitempty"`
	Completed   int    `json:"completed,omitempty"`
	Total       int    `json:"total,omitempty"`
	// Progress stores stage-specific resumable data as JSON. Keeping this
	// opaque in core avoids a package cycle with active scanners.
	Progress  json.RawMessage `json:"progress,omitempty"`
	UpdatedAt string          `json:"updated_at"`
}

// TaskCheckpoint is a resumable snapshot of an asynchronous collection task.
type TaskCheckpoint struct {
	ID      string `json:"id"`
	Request string `json:"request"`
	Status  string `json:"status"`
	// SourceStates 只按 source 名做 key，多目标批量时会被每个目标依次覆盖，
	// 因此**只有单目标运行**才能拿它判断“哪些活干完了”。多目标要看 DoneTargets。
	SourceStates map[string]CheckpointSourceState `json:"source_states"`
	// DoneTargets 是已经完整跑完的目标。多目标批量断点续跑靠它——按 source 名
	// 记录无法表达“724 个目标里跑完了哪 112 个”。目标级并行下完成顺序是乱的，
	// 所以这里是集合语义，不是“跑到第几个”。
	DoneTargets []string                         `json:"done_targets"`
	StageStates map[string]CheckpointSourceState `json:"stage_states"`
	StageAssets map[string][]*models.Asset       `json:"stage_assets"`
	Assets      []*models.Asset                  `json:"assets"`
	CreatedAt   time.Time                        `json:"created_at"`
	UpdatedAt   time.Time                        `json:"updated_at"`
}

// ensureDir 确保目录存在
func ensureDir() error {
	dir := filepath.Dir(DBPath)
	return os.MkdirAll(dir, 0700)
}

// openDB 打开数据库连接
func openDB() (*sql.DB, error) {
	if err := ensureDir(); err != nil {
		return nil, fmt.Errorf("ensure dir: %w", err)
	}
	// Configure connection-scoped pragmas in the DSN so every pooled
	// connection enforces the same foreign-key and lock-wait behavior.
	// Reserve the writer before transaction reads. With deferred transactions,
	// a later read-to-write upgrade can fail immediately (SQLITE_BUSY_SNAPSHOT)
	// even with WAL and a busy timeout. ReadOnly transactions remain deferred.
	db, err := sql.Open("sqlite", DBPath+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(30000)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	// Also exercise the first connection immediately, so a malformed pragma
	// or inaccessible database fails during open instead of on the first write.
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable foreign keys: %w", err)
	}
	if _, err := db.Exec(`PRAGMA busy_timeout = 30000`); err != nil {
		db.Close()
		return nil, fmt.Errorf("set busy timeout: %w", err)
	}
	return db, nil
}

// InitDB 初始化数据库表（含老库 schema 迁移）。
//
// 兼容 Python 版留下的旧库（assets 表 schema 不一定有 created_at 等列）。
// 策略：CREATE IF NOT EXISTS 建新表 + 检测每个期望列是否存在 → 不存在就 ALTER ADD。
func InitDB() error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	// WAL lets checkpoint readers coexist with progress/outbox writers. Set
	// this once at initialization, never while opening every connection.
	if _, err := db.Exec("PRAGMA journal_mode = WAL"); err != nil {
		return fmt.Errorf("enable WAL: %w", err)
	}

	sqlStmt := `
CREATE TABLE IF NOT EXISTS projects (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 128),
    type        TEXT NOT NULL CHECK(length(trim(type)) BETWEEN 1 AND 64),
    region      TEXT NOT NULL DEFAULT 'domestic' CHECK(region IN ('domestic','foreign')),
    description TEXT NOT NULL DEFAULT '' CHECK(length(description) <= 4096),
    status      TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','paused','archived')),
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_projects_status_updated ON projects(status, updated_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK(length(trim(username)) BETWEEN 1 AND 128),
    display_name  TEXT NOT NULL DEFAULT '' CHECK(length(display_name) <= 256),
    email         TEXT NOT NULL DEFAULT '' CHECK(length(email) <= 320),
    role          TEXT NOT NULL DEFAULT 'viewer' CHECK(role IN ('admin','analyst','viewer')),
    status        TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
    password_hash TEXT NOT NULL CHECK(length(password_hash) BETWEEN 1 AND 256),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    last_login_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_users_status_role ON users(status, role, username COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,
    query       TEXT,
    targets     TEXT,
    asset_count INTEGER DEFAULT 0,
    meta        TEXT,
    created_at  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS assets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL,
    data        TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_assets_session_id ON assets(session_id);
CREATE TABLE IF NOT EXISTS project_scopes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scope_type  TEXT NOT NULL CHECK(scope_type IN ('root_domain','icp','company','keyword','exclude')),
    value       TEXT NOT NULL CHECK(length(trim(value)) BETWEEN 1 AND 2048),
    note        TEXT NOT NULL DEFAULT '' CHECK(length(note) <= 1024),
    created_at  TEXT NOT NULL,
    UNIQUE(project_id, scope_type, value)
);
CREATE INDEX IF NOT EXISTS idx_project_scopes_project_type ON project_scopes(project_id, scope_type, id);
CREATE TABLE IF NOT EXISTS project_js_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name        TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 128),
    seeds       TEXT NOT NULL DEFAULT '' CHECK(length(seeds) <= 1048576),
    config      TEXT NOT NULL DEFAULT '' CHECK(length(config) <= 1048576),
    result      TEXT NOT NULL DEFAULT '' CHECK(length(result) <= 4194304),
    status      TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','failed','cancelled')),
    error       TEXT NOT NULL DEFAULT '' CHECK(length(error) <= 16384),
	progress_completed INTEGER NOT NULL DEFAULT 0 CHECK(progress_completed >= 0),
	progress_total INTEGER NOT NULL DEFAULT 0 CHECK(progress_total >= 0),
	current_url TEXT NOT NULL DEFAULT '' CHECK(length(current_url) <= 8192),
	started_at TEXT,
	finished_at TEXT,
	retry_of INTEGER REFERENCES project_js_runs(id) ON DELETE SET NULL,
	attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1),
	trigger_type TEXT NOT NULL DEFAULT 'manual' CHECK(length(trigger_type) BETWEEN 1 AND 64),
	source_run_id TEXT NOT NULL DEFAULT '' CHECK(length(source_run_id) <= 128),
	batch_index INTEGER NOT NULL DEFAULT 0 CHECK(batch_index >= 0),
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_project_js_runs_project_time ON project_js_runs(project_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_project_js_runs_status ON project_js_runs(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_project_js_runs_recovery ON project_js_runs(status, created_at, id);
CREATE TABLE IF NOT EXISTS project_js_run_payloads (
	run_id INTEGER PRIMARY KEY REFERENCES project_js_runs(id) ON DELETE CASCADE,
	codec TEXT NOT NULL DEFAULT 'gzip-json' CHECK(codec = 'gzip-json'),
	payload BLOB NOT NULL,
	original_size INTEGER NOT NULL CHECK(original_size >= 0),
	checksum TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS project_js_pages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	url TEXT NOT NULL CHECK(length(url) BETWEEN 1 AND 8192),
	source TEXT NOT NULL DEFAULT '',
	depth INTEGER NOT NULL DEFAULT 0,
	http_status INTEGER NOT NULL DEFAULT 0,
	content_type TEXT NOT NULL DEFAULT '',
	body_length INTEGER NOT NULL DEFAULT 0,
	body_sha256 TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	UNIQUE(run_id, url)
);
CREATE INDEX IF NOT EXISTS idx_project_js_pages_run_status ON project_js_pages(run_id, http_status, id);
CREATE TABLE IF NOT EXISTS project_js_page_checkpoints (
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	page_url TEXT NOT NULL CHECK(length(page_url) BETWEEN 1 AND 8192),
	checkpoint TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	PRIMARY KEY(run_id, page_url)
);
CREATE INDEX IF NOT EXISTS idx_project_js_checkpoints_updated ON project_js_page_checkpoints(run_id, updated_at, page_url);
CREATE INDEX IF NOT EXISTS idx_project_js_checkpoints_sequence ON project_js_page_checkpoints(run_id);
CREATE TABLE IF NOT EXISTS project_js_delivery_state (
	run_id INTEGER PRIMARY KEY REFERENCES project_js_runs(id) ON DELETE CASCADE,
	after_rowid INTEGER NOT NULL DEFAULT 0,
	queued_pages INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS project_js_files (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	url TEXT NOT NULL CHECK(length(url) BETWEEN 1 AND 8192),
	source TEXT NOT NULL DEFAULT '',
	depth INTEGER NOT NULL DEFAULT 0,
	http_status INTEGER NOT NULL DEFAULT 0,
	content_type TEXT NOT NULL DEFAULT '',
	body_length INTEGER NOT NULL DEFAULT 0,
	body_sha256 TEXT NOT NULL DEFAULT '',
	source_map_url TEXT NOT NULL DEFAULT '',
	endpoint_count INTEGER NOT NULL DEFAULT 0,
	builtin_matches INTEGER NOT NULL DEFAULT 0,
	hae_matches INTEGER NOT NULL DEFAULT 0,
	reference_count INTEGER NOT NULL DEFAULT 0,
	is_key INTEGER NOT NULL DEFAULT 0,
	key_score INTEGER NOT NULL DEFAULT 0,
	reasons TEXT NOT NULL DEFAULT '[]',
	UNIQUE(run_id, url)
);
CREATE INDEX IF NOT EXISTS idx_project_js_files_run_key ON project_js_files(run_id, is_key DESC, key_score DESC, url);
CREATE INDEX IF NOT EXISTS idx_project_js_files_run_hash ON project_js_files(run_id, body_sha256);
CREATE TABLE IF NOT EXISTS project_js_inline_scripts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	page_url TEXT NOT NULL CHECK(length(page_url) BETWEEN 1 AND 8192),
	script_index INTEGER NOT NULL CHECK(script_index >= 0),
	type TEXT NOT NULL DEFAULT 'classic' CHECK(length(type) <= 128),
	body_length INTEGER NOT NULL DEFAULT 0 CHECK(body_length >= 0),
	body_sha256 TEXT NOT NULL DEFAULT '',
	endpoint_count INTEGER NOT NULL DEFAULT 0 CHECK(endpoint_count >= 0),
	builtin_matches INTEGER NOT NULL DEFAULT 0 CHECK(builtin_matches >= 0),
	hae_matches INTEGER NOT NULL DEFAULT 0 CHECK(hae_matches >= 0),
	is_key INTEGER NOT NULL DEFAULT 0,
	key_score INTEGER NOT NULL DEFAULT 0,
	reasons TEXT NOT NULL DEFAULT '[]',
	UNIQUE(run_id, page_url, script_index)
);
CREATE INDEX IF NOT EXISTS idx_project_js_inline_run_key ON project_js_inline_scripts(run_id, is_key DESC, key_score DESC, page_url, script_index);
CREATE TABLE IF NOT EXISTS project_js_routes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 8192),
	kind TEXT NOT NULL DEFAULT 'url',
	methods TEXT NOT NULL DEFAULT '[]',
	sources TEXT NOT NULL DEFAULT '[]',
	rules TEXT NOT NULL DEFAULT '[]',
	parameters TEXT NOT NULL DEFAULT '[]',
	UNIQUE(run_id, value)
);
CREATE INDEX IF NOT EXISTS idx_project_js_routes_run_kind ON project_js_routes(run_id, kind, value);
CREATE TABLE IF NOT EXISTS project_js_source_maps (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	url TEXT NOT NULL CHECK(length(url) BETWEEN 1 AND 8192),
	version INTEGER NOT NULL DEFAULT 0,
	file TEXT NOT NULL DEFAULT '',
	sources TEXT NOT NULL DEFAULT '[]',
	has_content INTEGER NOT NULL DEFAULT 0,
	bytes_recovered INTEGER NOT NULL DEFAULT 0,
	secrets_in_content INTEGER NOT NULL DEFAULT 0,
	UNIQUE(run_id, url)
);
CREATE INDEX IF NOT EXISTS idx_project_js_source_maps_run ON project_js_source_maps(run_id, url);
CREATE TABLE IF NOT EXISTS project_js_parameters (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 2048),
	scope TEXT NOT NULL DEFAULT 'global' CHECK(length(scope) <= 64),
	owner TEXT NOT NULL DEFAULT '' CHECK(length(owner) <= 8192),
	UNIQUE(run_id, name, scope, owner)
);
CREATE INDEX IF NOT EXISTS idx_project_js_parameters_run_name ON project_js_parameters(run_id, name, scope, owner);
CREATE TABLE IF NOT EXISTS project_js_findings (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL REFERENCES project_js_runs(id) ON DELETE CASCADE,
	finding_key TEXT NOT NULL,
	source_url TEXT NOT NULL DEFAULT '',
	engine TEXT NOT NULL CHECK(engine IN ('builtin','hae')),
	type TEXT NOT NULL DEFAULT '',
	rule_key TEXT NOT NULL DEFAULT '',
	group_name TEXT NOT NULL DEFAULT '',
	rule_name TEXT NOT NULL DEFAULT '',
	display_value TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	method TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT '',
	protected INTEGER NOT NULL DEFAULT 0,
	UNIQUE(run_id, finding_key)
);
CREATE INDEX IF NOT EXISTS idx_project_js_findings_run_engine ON project_js_findings(run_id, engine, rule_key, source_url);
CREATE TABLE IF NOT EXISTS task_checkpoints (
    id            TEXT PRIMARY KEY,
    request       TEXT NOT NULL,
    status        TEXT NOT NULL,
    source_states TEXT NOT NULL DEFAULT '{}',
    done_targets  TEXT NOT NULL DEFAULT '[]',
    stage_states  TEXT NOT NULL DEFAULT '{}',
    stage_assets  TEXT NOT NULL DEFAULT '{}',
    assets        TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_checkpoints_status ON task_checkpoints(status);
CREATE TABLE IF NOT EXISTS checkpoint_assets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    checkpoint_id TEXT NOT NULL REFERENCES task_checkpoints(id) ON DELETE CASCADE,
    -- '' = 纯追加（每跑完一个源/一个目标一行，只增不改）。
    -- 非空 = active 链某个 stage 的当前快照，重跑时整行替换，所以要能按它定位。
    slot          TEXT NOT NULL DEFAULT '',
    payload       TEXT NOT NULL,
    count         INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checkpoint_assets_cp ON checkpoint_assets(checkpoint_id, id);
CREATE INDEX IF NOT EXISTS idx_checkpoint_assets_slot ON checkpoint_assets(checkpoint_id, slot);
`
	if _, err = db.Exec(sqlStmt); err != nil {
		return fmt.Errorf("exec schema: %w", err)
	}
	if err := migrateAssetXOutboxState(db); err != nil {
		return fmt.Errorf("initialize outbox state: %w", err)
	}
	// 兼容老库：补齐缺失列（Python 版 schema 可能没有 created_at / meta / query 等）。
	type colSpec struct{ name, ddl string }
	migrations := map[string][]colSpec{
		"projects": {
			{"region", "ALTER TABLE projects ADD COLUMN region TEXT NOT NULL DEFAULT 'domestic' CHECK(region IN ('domestic','foreign'))"},
		},
		"users": {
			// A few early development databases had only username/password;
			// add the public metadata columns without exposing or rewriting old
			// password material.
			{"display_name", "ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''"},
			{"email", "ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''"},
			{"role", "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'"},
			{"status", "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'"},
			{"password_hash", "ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''"},
			{"created_at", "ALTER TABLE users ADD COLUMN created_at TEXT NOT NULL DEFAULT ''"},
			{"updated_at", "ALTER TABLE users ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''"},
			{"last_login_at", "ALTER TABLE users ADD COLUMN last_login_at TEXT"},
		},
		"sessions": {
			{"project_id", "ALTER TABLE sessions ADD COLUMN project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL"},
			{"query", "ALTER TABLE sessions ADD COLUMN query TEXT"},
			{"targets", "ALTER TABLE sessions ADD COLUMN targets TEXT"},
			{"asset_count", "ALTER TABLE sessions ADD COLUMN asset_count INTEGER DEFAULT 0"},
			{"meta", "ALTER TABLE sessions ADD COLUMN meta TEXT"},
			{"notes", "ALTER TABLE sessions ADD COLUMN notes TEXT NOT NULL DEFAULT ''"},
			{"created_at", "ALTER TABLE sessions ADD COLUMN created_at TEXT NOT NULL DEFAULT ''"},
		},
		"assets": {
			{"data", "ALTER TABLE assets ADD COLUMN data TEXT NOT NULL DEFAULT ''"},
			{"created_at", "ALTER TABLE assets ADD COLUMN created_at TEXT NOT NULL DEFAULT ''"},
			// is_raw=1 表示采集原始堆（dedup 前），=0 是当前视图（默认 smart-dedup 后）
			{"is_raw", "ALTER TABLE assets ADD COLUMN is_raw INTEGER NOT NULL DEFAULT 0"},
		},
		"task_checkpoints": {
			{"stage_states", "ALTER TABLE task_checkpoints ADD COLUMN stage_states TEXT NOT NULL DEFAULT '{}'"},
			{"stage_assets", "ALTER TABLE task_checkpoints ADD COLUMN stage_assets TEXT NOT NULL DEFAULT '{}'"},
			// 老库里已有的 checkpoint 补成 '[]'（“一个目标都没跑完”）。这意味着
			// 升级前就在跑、且被中断的那一轮仍然会从头开始——旧数据里根本没记
			// 哪些目标完成了，推断不出来。升级之后新建的运行才能真正续跑。
			{"done_targets", "ALTER TABLE task_checkpoints ADD COLUMN done_targets TEXT NOT NULL DEFAULT '[]'"},
		},
		"project_js_runs": {
			{"progress_completed", "ALTER TABLE project_js_runs ADD COLUMN progress_completed INTEGER NOT NULL DEFAULT 0 CHECK(progress_completed >= 0)"},
			{"progress_total", "ALTER TABLE project_js_runs ADD COLUMN progress_total INTEGER NOT NULL DEFAULT 0 CHECK(progress_total >= 0)"},
			{"current_url", "ALTER TABLE project_js_runs ADD COLUMN current_url TEXT NOT NULL DEFAULT '' CHECK(length(current_url) <= 8192)"},
			{"started_at", "ALTER TABLE project_js_runs ADD COLUMN started_at TEXT"},
			{"finished_at", "ALTER TABLE project_js_runs ADD COLUMN finished_at TEXT"},
			{"retry_of", "ALTER TABLE project_js_runs ADD COLUMN retry_of INTEGER REFERENCES project_js_runs(id) ON DELETE SET NULL"},
			{"attempt", "ALTER TABLE project_js_runs ADD COLUMN attempt INTEGER NOT NULL DEFAULT 1 CHECK(attempt >= 1)"},
			{"trigger_type", "ALTER TABLE project_js_runs ADD COLUMN trigger_type TEXT NOT NULL DEFAULT 'manual' CHECK(length(trigger_type) BETWEEN 1 AND 64)"},
			{"source_run_id", "ALTER TABLE project_js_runs ADD COLUMN source_run_id TEXT NOT NULL DEFAULT '' CHECK(length(source_run_id) <= 128)"},
			{"batch_index", "ALTER TABLE project_js_runs ADD COLUMN batch_index INTEGER NOT NULL DEFAULT 0 CHECK(batch_index >= 0)"},
		},
	}
	for table, specs := range migrations {
		existing, err := tableColumns(db, table)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", table, err)
		}
		for _, spec := range specs {
			if _, ok := existing[spec.name]; ok {
				continue
			}
			if _, err := db.Exec(spec.ddl); err != nil {
				return fmt.Errorf("migrate %s.%s: %w", table, spec.name, err)
			}
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_sessions_project_created ON sessions(project_id, created_at DESC, id DESC)`); err != nil {
		return fmt.Errorf("create sessions project index: %w", err)
	}
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS idx_projects_region_updated ON projects(region, updated_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_project_js_runs_recovery ON project_js_runs(status, created_at, id)`,
		`CREATE INDEX IF NOT EXISTS idx_project_js_runs_retry ON project_js_runs(retry_of, id)`,
		`DROP INDEX IF EXISTS idx_project_js_runs_auto_source`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_project_js_runs_auto_source ON project_js_runs(project_id,trigger_type,source_run_id,batch_index) WHERE trigger_type LIKE 'auto_%' AND source_run_id<>''`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("create JavaScript run index: %w", err)
		}
	}
	return migrateProjectJSPayloadLimits(db)
}

var projectStatuses = map[string]struct{}{
	"active": {}, "paused": {}, "archived": {},
}

var projectScopeTypes = map[string]struct{}{
	"root_domain": {}, "icp": {}, "company": {}, "keyword": {}, "exclude": {},
}

var projectJSRunStatuses = map[string]struct{}{
	"queued": {}, "running": {}, "done": {}, "failed": {}, "cancelled": {},
}

func normalizePage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 30
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}

func cleanSingleLine(label, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", label, max)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s contains control characters", label)
		}
	}
	return value, nil
}

func cleanText(label, value string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if max > 0 && len(value) > max {
		return "", fmt.Errorf("%s exceeds %d bytes", label, max)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return "", fmt.Errorf("%s contains NUL", label)
	}
	return value, nil
}

func normalizeProject(name, projectType, description, status string) (Project, error) {
	var out Project
	var err error
	if out.Name, err = cleanSingleLine("project name", name, 128); err != nil {
		return out, err
	}
	if out.Type, err = cleanSingleLine("project type", projectType, 64); err != nil {
		return out, err
	}
	if out.Description, err = cleanText("project description", description, 4096); err != nil {
		return out, err
	}
	out.Status = strings.ToLower(strings.TrimSpace(status))
	if out.Status == "" {
		out.Status = "active"
	}
	if _, ok := projectStatuses[out.Status]; !ok {
		return out, fmt.Errorf("invalid project status %q", status)
	}
	return out, nil
}

func scanProject(row interface{ Scan(...any) error }) (Project, error) {
	var project Project
	var createdAt, updatedAt string
	if err := row.Scan(
		&project.ID, &project.Name, &project.Type, &project.Region, &project.Description, &project.Status,
		&createdAt, &updatedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return project, ErrProjectNotFound
		}
		return project, err
	}
	project.CreatedAt = parseDBTime(createdAt)
	project.UpdatedAt = parseDBTime(updatedAt)
	return project, nil
}

func projectByID(db interface {
	QueryRow(query string, args ...any) *sql.Row
}, projectID int) (Project, error) {
	if projectID <= 0 {
		return Project{}, ErrProjectNotFound
	}
	return scanProject(db.QueryRow(`SELECT id,name,type,region,description,status,created_at,updated_at
		FROM projects WHERE id = ?`, projectID))
}

// NormalizeProjectRegion accepts only the two persistent project groups.
func NormalizeProjectRegion(region string) (string, error) {
	region = strings.ToLower(strings.TrimSpace(region))
	if region != "domestic" && region != "foreign" {
		return "", fmt.Errorf("region must be domestic or foreign")
	}
	return region, nil
}

func CreateProject(name, projectType, description, status string, regions ...string) (Project, error) {
	project, err := normalizeProject(name, projectType, description, status)
	if err != nil {
		return Project{}, err
	}
	region := "domestic"
	if len(regions) > 0 {
		region = regions[0]
	}
	project.Region, err = NormalizeProjectRegion(region)
	if err != nil {
		return Project{}, err
	}
	db, err := openDB()
	if err != nil {
		return Project{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return Project{}, fmt.Errorf("begin create project: %w", err)
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(`INSERT INTO projects(name,type,region,description,status,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?)`, project.Name, project.Type, project.Region, project.Description, project.Status, now, now)
	if err != nil {
		return Project{}, fmt.Errorf("insert project: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Project{}, fmt.Errorf("read project id: %w", err)
	}
	project.ID = int(id)
	project.CreatedAt = parseDBTime(now)
	project.UpdatedAt = project.CreatedAt
	if err := tx.Commit(); err != nil {
		return Project{}, fmt.Errorf("commit create project: %w", err)
	}
	return project, nil
}

func UpdateProject(projectID int, name, projectType, description, status string, regions ...string) (Project, error) {
	project, err := normalizeProject(name, projectType, description, status)
	if err != nil {
		return Project{}, err
	}
	if len(regions) > 0 {
		project.Region, err = NormalizeProjectRegion(regions[0])
		if err != nil {
			return Project{}, err
		}
	}
	db, err := openDB()
	if err != nil {
		return Project{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return Project{}, fmt.Errorf("begin update project: %w", err)
	}
	defer tx.Rollback()
	current, err := projectByID(tx, projectID)
	if err != nil {
		return Project{}, err
	}
	if len(regions) == 0 {
		project.Region = current.Region
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`UPDATE projects SET name=?,type=?,region=?,description=?,status=?,updated_at=?
		WHERE id=?`, project.Name, project.Type, project.Region, project.Description, project.Status, now, projectID); err != nil {
		return Project{}, fmt.Errorf("update project: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Project{}, fmt.Errorf("commit update project: %w", err)
	}
	return GetProject(projectID)
}

func GetProject(projectID int) (Project, error) {
	db, err := openDB()
	if err != nil {
		return Project{}, err
	}
	defer db.Close()
	return projectByID(db, projectID)
}

func ListProjectsPage(page, pageSize int, regions ...string) (ProjectPage, error) {
	page, pageSize = normalizePage(page, pageSize)
	where := ""
	var args []any
	if len(regions) > 0 && strings.TrimSpace(regions[0]) != "" {
		region, err := NormalizeProjectRegion(regions[0])
		if err != nil {
			return ProjectPage{}, err
		}
		where = " WHERE region=?"
		args = append(args, region)
	}
	db, err := openDB()
	if err != nil {
		return ProjectPage{}, err
	}
	defer db.Close()
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM projects`+where, args...).Scan(&total); err != nil {
		return ProjectPage{}, fmt.Errorf("count projects: %w", err)
	}
	args = append(args, pageSize, (page-1)*pageSize)
	rows, err := db.Query(`SELECT id,name,type,region,description,status,created_at,updated_at
		FROM projects`+where+` ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return ProjectPage{}, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()
	items := make([]Project, 0, pageSize)
	for rows.Next() {
		project, err := scanProject(rows)
		if err != nil {
			return ProjectPage{}, fmt.Errorf("scan project: %w", err)
		}
		items = append(items, project)
	}
	if err := rows.Err(); err != nil {
		return ProjectPage{}, fmt.Errorf("iterate projects: %w", err)
	}
	totalPages := 0
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}
	return ProjectPage{
		Items: items, Page: page, PageSize: pageSize, Total: total, TotalPages: totalPages,
	}, nil
}

func DeleteProject(projectID int) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin delete project: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM projects WHERE id=?`, projectID)
	if err != nil {
		return fmt.Errorf("delete project: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrProjectNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete project: %w", err)
	}
	return nil
}

func normalizeProjectScope(projectID int, scope ProjectScope) (ProjectScope, error) {
	if projectID <= 0 {
		return ProjectScope{}, ErrProjectNotFound
	}
	scope.ProjectID = projectID
	scope.ScopeType = strings.ToLower(strings.TrimSpace(scope.ScopeType))
	if _, ok := projectScopeTypes[scope.ScopeType]; !ok {
		return ProjectScope{}, fmt.Errorf("invalid project scope type %q", scope.ScopeType)
	}
	value, err := cleanSingleLine("project scope value", scope.Value, 2048)
	if err != nil {
		return ProjectScope{}, err
	}
	if scope.ScopeType == "root_domain" {
		value = strings.ToLower(strings.TrimSuffix(value, "."))
		if value == "" {
			return ProjectScope{}, fmt.Errorf("project scope value is required")
		}
	}
	scope.Value = value
	if scope.Note, err = cleanText("project scope note", scope.Note, 1024); err != nil {
		return ProjectScope{}, err
	}
	return scope, nil
}

func scanProjectScope(row interface{ Scan(...any) error }) (ProjectScope, error) {
	var scope ProjectScope
	var createdAt string
	if err := row.Scan(
		&scope.ID, &scope.ProjectID, &scope.ScopeType, &scope.Value, &scope.Note, &createdAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return scope, ErrProjectScopeNotFound
		}
		return scope, err
	}
	scope.CreatedAt = parseDBTime(createdAt)
	return scope, nil
}

func ListProjectScopes(projectID int) ([]ProjectScope, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if _, err := projectByID(db, projectID); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT id,project_id,scope_type,value,note,created_at
		FROM project_scopes WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, fmt.Errorf("list project scopes: %w", err)
	}
	defer rows.Close()
	items := make([]ProjectScope, 0)
	for rows.Next() {
		scope, err := scanProjectScope(rows)
		if err != nil {
			return nil, fmt.Errorf("scan project scope: %w", err)
		}
		items = append(items, scope)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate project scopes: %w", err)
	}
	return items, nil
}

func ReplaceProjectScopes(projectID int, scopes []ProjectScope) ([]ProjectScope, error) {
	normalized := make([]ProjectScope, len(scopes))
	seen := make(map[string]struct{}, len(scopes))
	for index, scope := range scopes {
		clean, err := normalizeProjectScope(projectID, scope)
		if err != nil {
			return nil, fmt.Errorf("scope %d: %w", index, err)
		}
		key := clean.ScopeType + "\x00" + clean.Value
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("%w: %s %s", ErrProjectScopeExists, clean.ScopeType, clean.Value)
		}
		seen[key] = struct{}{}
		normalized[index] = clean
	}
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return nil, fmt.Errorf("begin replace project scopes: %w", err)
	}
	defer tx.Rollback()
	if _, err := projectByID(tx, projectID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM project_scopes WHERE project_id=?`, projectID); err != nil {
		return nil, fmt.Errorf("clear project scopes: %w", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO project_scopes(project_id,scope_type,value,note,created_at)
		VALUES(?,?,?,?,?)`)
	if err != nil {
		return nil, fmt.Errorf("prepare project scopes: %w", err)
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for index := range normalized {
		res, err := stmt.Exec(
			projectID, normalized[index].ScopeType, normalized[index].Value, normalized[index].Note, now,
		)
		if err != nil {
			return nil, fmt.Errorf("insert project scope: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, fmt.Errorf("read project scope id: %w", err)
		}
		normalized[index].ID = int(id)
		normalized[index].CreatedAt = parseDBTime(now)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit project scopes: %w", err)
	}
	return normalized, nil
}

func AddProjectScope(projectID int, scope ProjectScope) (ProjectScope, error) {
	scope, err := normalizeProjectScope(projectID, scope)
	if err != nil {
		return ProjectScope{}, err
	}
	db, err := openDB()
	if err != nil {
		return ProjectScope{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return ProjectScope{}, fmt.Errorf("begin add project scope: %w", err)
	}
	defer tx.Rollback()
	if _, err := projectByID(tx, projectID); err != nil {
		return ProjectScope{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(`INSERT INTO project_scopes(project_id,scope_type,value,note,created_at)
		VALUES(?,?,?,?,?)`, projectID, scope.ScopeType, scope.Value, scope.Note, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			return ProjectScope{}, fmt.Errorf("%w: %s %s", ErrProjectScopeExists, scope.ScopeType, scope.Value)
		}
		return ProjectScope{}, fmt.Errorf("insert project scope: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return ProjectScope{}, fmt.Errorf("read project scope id: %w", err)
	}
	scope.ID = int(id)
	scope.CreatedAt = parseDBTime(now)
	if err := tx.Commit(); err != nil {
		return ProjectScope{}, fmt.Errorf("commit project scope: %w", err)
	}
	return scope, nil
}

func DeleteProjectScope(projectID, scopeID int) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := projectByID(db, projectID); err != nil {
		return err
	}
	res, err := db.Exec(`DELETE FROM project_scopes WHERE id=? AND project_id=?`, scopeID, projectID)
	if err != nil {
		return fmt.Errorf("delete project scope: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return ErrProjectScopeNotFound
	}
	return nil
}

func normalizeProjectJSRun(run ProjectJSRun) (ProjectJSRun, error) {
	if run.ProjectID <= 0 {
		return ProjectJSRun{}, ErrProjectNotFound
	}
	var err error
	if run.Name, err = cleanSingleLine("JavaScript run name", run.Name, 128); err != nil {
		return ProjectJSRun{}, err
	}
	if run.Seeds, err = cleanText("JavaScript run seeds", run.Seeds, 1024*1024); err != nil {
		return ProjectJSRun{}, err
	}
	if run.Config, err = cleanText("JavaScript run config", run.Config, 1024*1024); err != nil {
		return ProjectJSRun{}, err
	}
	if run.Result, err = cleanText("JavaScript run result", run.Result, 0); err != nil {
		return ProjectJSRun{}, err
	}
	if run.Error, err = cleanText("JavaScript run error", run.Error, 16*1024); err != nil {
		return ProjectJSRun{}, err
	}
	if run.CurrentURL, err = cleanText("JavaScript run current URL", run.CurrentURL, 8192); err != nil {
		return ProjectJSRun{}, err
	}
	run.Trigger = strings.ToLower(strings.TrimSpace(run.Trigger))
	if run.Trigger == "" {
		run.Trigger = "manual"
	}
	if run.Trigger, err = cleanSingleLine("JavaScript run trigger", run.Trigger, 64); err != nil {
		return ProjectJSRun{}, err
	}
	if run.SourceRunID, err = cleanText("JavaScript source run id", run.SourceRunID, 128); err != nil {
		return ProjectJSRun{}, err
	}
	if run.BatchIndex < 0 {
		return ProjectJSRun{}, fmt.Errorf("JavaScript run batch index cannot be negative")
	}
	if strings.HasPrefix(run.Trigger, "auto_") && run.SourceRunID == "" {
		return ProjectJSRun{}, fmt.Errorf("automatic JavaScript run requires source_run_id")
	}
	if run.ProgressCompleted < 0 || run.ProgressTotal < 0 {
		return ProjectJSRun{}, fmt.Errorf("JavaScript run progress cannot be negative")
	}
	if run.ProgressTotal > 0 && run.ProgressCompleted > run.ProgressTotal {
		return ProjectJSRun{}, fmt.Errorf("JavaScript run completed progress exceeds total")
	}
	if run.RetryOf != nil && *run.RetryOf <= 0 {
		return ProjectJSRun{}, fmt.Errorf("invalid JavaScript retry run")
	}
	if run.Attempt <= 0 {
		run.Attempt = 1
	}
	run.Status = strings.ToLower(strings.TrimSpace(run.Status))
	if run.Status == "" {
		run.Status = "queued"
	}
	if _, ok := projectJSRunStatuses[run.Status]; !ok {
		return ProjectJSRun{}, fmt.Errorf("invalid JavaScript run status %q", run.Status)
	}
	now := time.Now().UTC()
	if run.Status == "running" && run.StartedAt == nil {
		run.StartedAt = &now
	}
	if (run.Status == "done" || run.Status == "failed" || run.Status == "cancelled") && run.FinishedAt == nil {
		run.FinishedAt = &now
	}
	return run, nil
}

func scanProjectJSRun(row interface{ Scan(...any) error }, includeResult bool) (ProjectJSRun, error) {
	var run ProjectJSRun
	var createdAt, updatedAt string
	var startedAt, finishedAt sql.NullString
	var retryOf sql.NullInt64
	var err error
	if includeResult {
		err = row.Scan(
			&run.ID, &run.ProjectID, &run.Name, &run.Seeds, &run.Config, &run.Result,
			&run.Status, &run.Error, &run.ProgressCompleted, &run.ProgressTotal, &run.CurrentURL,
			&startedAt, &finishedAt, &retryOf, &run.Attempt, &run.Trigger, &run.SourceRunID,
			&run.BatchIndex, &createdAt, &updatedAt,
		)
	} else {
		err = row.Scan(
			&run.ID, &run.ProjectID, &run.Name, &run.Seeds, &run.Config,
			&run.Status, &run.Error, &run.ProgressCompleted, &run.ProgressTotal, &run.CurrentURL,
			&startedAt, &finishedAt, &retryOf, &run.Attempt, &run.Trigger, &run.SourceRunID,
			&run.BatchIndex, &createdAt, &updatedAt,
		)
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return run, ErrProjectJSRunNotFound
		}
		return run, err
	}
	run.CreatedAt = parseDBTime(createdAt)
	run.UpdatedAt = parseDBTime(updatedAt)
	if startedAt.Valid {
		value := parseDBTime(startedAt.String)
		run.StartedAt = &value
	}
	if finishedAt.Valid {
		value := parseDBTime(finishedAt.String)
		run.FinishedAt = &value
	}
	if retryOf.Valid {
		value := int(retryOf.Int64)
		run.RetryOf = &value
	}
	return run, nil
}

func projectJSRunTimeValue(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}
	return value.UTC().Format(time.RFC3339Nano)
}

// SaveProjectJSRun inserts a run when ID is zero and replaces its mutable
// fields when ID is positive. The project relation cannot be moved implicitly.
func SaveProjectJSRun(run ProjectJSRun) (ProjectJSRun, error) {
	run, err := normalizeProjectJSRun(run)
	if err != nil {
		return ProjectJSRun{}, err
	}
	inlineResult := run.Result
	var compressedPayload []byte
	var payloadChecksum string
	var payloadSize int
	if len(inlineResult) > maxInlineProjectJSRunResult {
		payload := json.RawMessage(inlineResult)
		compressedPayload, payloadChecksum, err = compressProjectJSPayload(payload)
		if err != nil {
			return ProjectJSRun{}, err
		}
		payloadSize = len(payload)
		inlineResult = ""
	}
	db, err := openDB()
	if err != nil {
		return ProjectJSRun{}, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return ProjectJSRun{}, fmt.Errorf("begin save JavaScript run: %w", err)
	}
	defer tx.Rollback()
	if err := lockProjectForWrite(tx, run.ProjectID); err != nil {
		return ProjectJSRun{}, err
	}
	if run.RetryOf != nil {
		if run.ID > 0 && *run.RetryOf == run.ID {
			return ProjectJSRun{}, fmt.Errorf("JavaScript run cannot retry itself")
		}
		var retryProjectID, retryAttempt int
		if err := tx.QueryRow(`SELECT project_id,attempt FROM project_js_runs WHERE id=?`, *run.RetryOf).Scan(&retryProjectID, &retryAttempt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ProjectJSRun{}, ErrProjectJSRunNotFound
			}
			return ProjectJSRun{}, fmt.Errorf("load retry source: %w", err)
		}
		if retryProjectID != run.ProjectID {
			return ProjectJSRun{}, ErrProjectJSRunNotFound
		}
		if run.Attempt <= 1 && retryAttempt >= 1 {
			run.Attempt = retryAttempt + 1
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if run.ID == 0 {
		res, err := tx.Exec(`INSERT INTO project_js_runs(
			project_id,name,seeds,config,result,status,error,progress_completed,progress_total,current_url,
			started_at,finished_at,retry_of,attempt,trigger_type,source_run_id,batch_index,created_at,updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			run.ProjectID, run.Name, run.Seeds, run.Config, inlineResult, run.Status, run.Error,
			run.ProgressCompleted, run.ProgressTotal, run.CurrentURL, projectJSRunTimeValue(run.StartedAt),
			projectJSRunTimeValue(run.FinishedAt), run.RetryOf, run.Attempt, run.Trigger, run.SourceRunID,
			run.BatchIndex, now, now)
		if err != nil {
			return ProjectJSRun{}, fmt.Errorf("insert JavaScript run: %w", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			return ProjectJSRun{}, fmt.Errorf("read JavaScript run id: %w", err)
		}
		run.ID = int(id)
	} else {
		res, err := tx.Exec(`UPDATE project_js_runs SET name=?,seeds=?,config=?,result=?,status=?,
			error=?,progress_completed=?,progress_total=?,current_url=?,started_at=?,finished_at=?,retry_of=?,
			attempt=?,trigger_type=?,source_run_id=?,batch_index=?,updated_at=? WHERE id=? AND project_id=?`,
			run.Name, run.Seeds, run.Config, inlineResult, run.Status, run.Error, run.ProgressCompleted,
			run.ProgressTotal, run.CurrentURL, projectJSRunTimeValue(run.StartedAt), projectJSRunTimeValue(run.FinishedAt),
			run.RetryOf, run.Attempt, run.Trigger, run.SourceRunID, run.BatchIndex, now, run.ID, run.ProjectID)
		if err != nil {
			return ProjectJSRun{}, fmt.Errorf("update JavaScript run: %w", err)
		}
		if affected, _ := res.RowsAffected(); affected == 0 {
			return ProjectJSRun{}, ErrProjectJSRunNotFound
		}
	}
	if len(compressedPayload) > 0 {
		if err := saveEncodedProjectJSRunPayloadTx(tx, run.ID, compressedPayload, payloadSize, payloadChecksum, now); err != nil {
			return ProjectJSRun{}, err
		}
	} else if run.Result != "" {
		if _, err := tx.Exec(`DELETE FROM project_js_run_payloads WHERE run_id=?`, run.ID); err != nil {
			return ProjectJSRun{}, fmt.Errorf("clear JavaScript run payload: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return ProjectJSRun{}, fmt.Errorf("commit JavaScript run: %w", err)
	}
	return GetProjectJSRun(run.ProjectID, run.ID)
}

func ListProjectJSRuns(projectID int) ([]ProjectJSRun, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if _, err := projectByID(db, projectID); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT id,project_id,name,seeds,config,status,error,progress_completed,
		progress_total,current_url,started_at,finished_at,retry_of,attempt,trigger_type,source_run_id,batch_index,created_at,updated_at
		FROM project_js_runs WHERE project_id=? ORDER BY created_at DESC,id DESC`, projectID)
	if err != nil {
		return nil, fmt.Errorf("list JavaScript runs: %w", err)
	}
	defer rows.Close()
	items := make([]ProjectJSRun, 0)
	for rows.Next() {
		run, err := scanProjectJSRun(rows, false)
		if err != nil {
			return nil, fmt.Errorf("scan JavaScript run: %w", err)
		}
		items = append(items, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate JavaScript runs: %w", err)
	}
	return items, nil
}

// GetProjectJSTriggeredRun returns one idempotent automatic JS run created
// from a parent collection task, trigger type, and batch index.
func GetProjectJSTriggeredRun(projectID int, trigger, sourceRunID string, batchIndex int) (ProjectJSRun, error) {
	db, err := openDB()
	if err != nil {
		return ProjectJSRun{}, err
	}
	defer db.Close()
	return scanProjectJSRun(db.QueryRow(`SELECT id,project_id,name,seeds,config,status,error,
		progress_completed,progress_total,current_url,started_at,finished_at,retry_of,attempt,
		trigger_type,source_run_id,batch_index,created_at,updated_at FROM project_js_runs
		WHERE project_id=? AND trigger_type=? AND source_run_id=? AND batch_index=?`,
		projectID, strings.ToLower(strings.TrimSpace(trigger)), strings.TrimSpace(sourceRunID), batchIndex), false)
}

// SaveProjectJSTriggeredRun inserts one automatic JS run or
// returns the existing row when the parent collection is resumed. The
// partial unique index is the final concurrency guard.
func SaveProjectJSTriggeredRun(run ProjectJSRun) (ProjectJSRun, bool, error) {
	run.Trigger = strings.ToLower(strings.TrimSpace(run.Trigger))
	if !strings.HasPrefix(run.Trigger, "auto_") {
		return ProjectJSRun{}, false, fmt.Errorf("automatic JavaScript trigger must start with auto_")
	}
	run.SourceRunID = strings.TrimSpace(run.SourceRunID)
	if existing, err := GetProjectJSTriggeredRun(run.ProjectID, run.Trigger, run.SourceRunID, run.BatchIndex); err == nil {
		return existing, false, nil
	} else if !errors.Is(err, ErrProjectJSRunNotFound) {
		return ProjectJSRun{}, false, err
	}
	saved, err := SaveProjectJSRun(run)
	if err == nil {
		return saved, true, nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "unique") {
		if existing, loadErr := GetProjectJSTriggeredRun(run.ProjectID, run.Trigger, run.SourceRunID, run.BatchIndex); loadErr == nil {
			return existing, false, nil
		}
	}
	return ProjectJSRun{}, false, err
}

func GetProjectJSAutoRun(projectID int, sourceRunID string, batchIndex int) (ProjectJSRun, error) {
	return GetProjectJSTriggeredRun(projectID, "auto_httpx", sourceRunID, batchIndex)
}

func SaveProjectJSAutoRun(run ProjectJSRun) (ProjectJSRun, bool, error) {
	run.Trigger = "auto_httpx"
	return SaveProjectJSTriggeredRun(run)
}

func GetProjectJSRun(projectID, runID int) (ProjectJSRun, error) {
	db, err := openDB()
	if err != nil {
		return ProjectJSRun{}, err
	}
	defer db.Close()
	run, err := getProjectJSRunMetaDB(db, projectID, runID, true)
	if err != nil {
		return ProjectJSRun{}, err
	}
	if run.Result == "" {
		if payload, payloadErr := loadProjectJSRunPayloadDB(db, runID); payloadErr == nil {
			run.Result = string(payload)
		} else if !errors.Is(payloadErr, ErrProjectJSRunPayloadNotFound) {
			return ProjectJSRun{}, payloadErr
		}
	}
	return run, nil
}

// GetProjectJSRunMeta returns run state without loading or decompressing the
// potentially large result payload. Use this for polling and control paths.
func GetProjectJSRunMeta(projectID, runID int) (ProjectJSRun, error) {
	db, err := openDB()
	if err != nil {
		return ProjectJSRun{}, err
	}
	defer db.Close()
	return getProjectJSRunMetaDB(db, projectID, runID, false)
}

func getProjectJSRunMetaDB(db *sql.DB, projectID, runID int, includeInlineResult bool) (ProjectJSRun, error) {
	if _, err := projectByID(db, projectID); err != nil {
		return ProjectJSRun{}, err
	}
	if includeInlineResult {
		return scanProjectJSRun(db.QueryRow(`SELECT id,project_id,name,seeds,config,result,status,error,
			progress_completed,progress_total,current_url,started_at,finished_at,retry_of,attempt,
			trigger_type,source_run_id,batch_index,created_at,updated_at FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID), true)
	}
	return scanProjectJSRun(db.QueryRow(`SELECT id,project_id,name,seeds,config,'',status,error,
		progress_completed,progress_total,current_url,started_at,finished_at,retry_of,attempt,
		trigger_type,source_run_id,batch_index,created_at,updated_at FROM project_js_runs WHERE id=? AND project_id=?`, runID, projectID), true)
}

// checkpointMu serializes read/modify/write updates from concurrent sources.
var checkpointMu sync.Mutex

// checkpointAssetsMigrated 记住本进程内已经拆过大列的 checkpoint。
//
// 纯粹是省一次查询：拆分本身幂等（列清空后再跑就是空操作），进程重启丢了这份记忆
// 也只是每个 checkpoint 多做一次 length() 检查。读写都在 checkpointMu 保护下。
var checkpointAssetsMigrated = map[string]struct{}{}

// migrateCheckpointAssetsLocked 把老结构的两个大 JSON 列（assets、stage_assets）
// 一次性拆进 checkpoint_assets 行表，然后清空它们。调用方必须持有 checkpointMu。
//
// 为什么必须拆：老写法每记一次结果，就要把整列读出来、反序列化、追加、再序列化写回，
// 全程还持着 checkpointMu。实测 124 源那轮跑到第 30 个目标时 assets 已经 96MB，
// 按这个斜率跑满 723 个目标是 2.3GB 的单列，全程累计读写约 1.7TB，marshal 时还要
// 同时持有原切片＋旧字符串＋新字节（峰值 6~7GB 内存）。这不是慢，是跑不完。
// 拆完之后每次写入都是一条 INSERT，与已收集的资产量无关。
//
// 拆分要还原原来的结构：老的 assets 列里**已经包含**各 stage 的资产（老代码是先从
// 聚合里删掉旧快照、再把新快照追加进去）。所以先把 stage 那部分摘出来各自成行，
// 剩下的才是纯追加部分——否则 stage 重跑时按 slot 换行，聚合里会留下一份删不掉的旧值。
func migrateCheckpointAssetsLocked(db *sql.DB, id string) error {
	if _, ok := checkpointAssetsMigrated[id]; ok {
		return nil
	}
	var assetsLen, stageLen int
	if err := db.QueryRow(`SELECT length(assets), length(stage_assets) FROM task_checkpoints WHERE id = ?`, id).
		Scan(&assetsLen, &stageLen); err != nil {
		return fmt.Errorf("load checkpoint %s: %w", id, err)
	}
	// "[]" 和 "{}" 都是 2 个字符，即"空"。
	if assetsLen <= 2 && stageLen <= 2 {
		checkpointAssetsMigrated[id] = struct{}{}
		return nil
	}
	var assetsJSON, stageAssetsJSON string
	if err := db.QueryRow(`SELECT assets, stage_assets FROM task_checkpoints WHERE id = ?`, id).
		Scan(&assetsJSON, &stageAssetsJSON); err != nil {
		return fmt.Errorf("load checkpoint %s: %w", id, err)
	}
	aggregate := make([]*models.Asset, 0)
	_ = json.Unmarshal([]byte(assetsJSON), &aggregate)
	stageAssets := make(map[string][]*models.Asset)
	_ = json.Unmarshal([]byte(stageAssetsJSON), &stageAssets)

	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// 排序只为让结果可复现（map 遍历顺序不定）。
	keys := make([]string, 0, len(stageAssets))
	for key := range stageAssets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	// 先把所有 stage 快照从聚合里摘干净，剩下的才是纯追加部分。
	for _, key := range keys {
		aggregate = removeCheckpointAssetCopies(aggregate, stageAssets[key])
	}
	// 插入顺序刻意做成「纯追加部分在前、stage 快照在后」：老代码就是把 stage 资产
	// 追加到聚合末尾的，这样拆完之后 LoadTaskCheckpoint 读出来的顺序和拆之前一致。
	if err := insertCheckpointAssetsTx(tx, id, "", aggregate, now); err != nil {
		return err
	}
	for _, key := range keys {
		if err := insertCheckpointAssetsTx(tx, id, key, stageAssets[key], now); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE task_checkpoints SET assets = '[]', stage_assets = '{}' WHERE id = ?`, id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	checkpointAssetsMigrated[id] = struct{}{}
	return nil
}

func insertCheckpointAssetsTx(tx *sql.Tx, id, slot string, assets []*models.Asset, now string) error {
	if len(assets) == 0 {
		return nil
	}
	payload, err := json.Marshal(assets)
	if err != nil {
		return fmt.Errorf("marshal checkpoint assets: %w", err)
	}
	_, err = tx.Exec(`INSERT INTO checkpoint_assets(checkpoint_id, slot, payload, count, created_at)
		VALUES (?, ?, ?, ?, ?)`, id, slot, string(payload), len(assets), now)
	return err
}

// appendCheckpointAssetsLocked 写入一批资产。调用方必须持有 checkpointMu，
// 并且已经调过 migrateCheckpointAssetsLocked。
//
// slot 为空 = 纯追加（一个源或一个目标跑完），只 INSERT。
// slot 非空 = 某个 active stage 的当前快照，先删掉该 slot 的旧行再插新行，
// 复刻老代码"从聚合里摘掉旧快照、把新快照接到末尾"的语义。
func appendCheckpointAssetsLocked(db *sql.DB, id, slot string, assets []*models.Asset, now string) error {
	if slot != "" {
		if _, err := db.Exec(`DELETE FROM checkpoint_assets WHERE checkpoint_id = ? AND slot = ?`, id, slot); err != nil {
			return err
		}
	}
	if len(assets) == 0 {
		return nil
	}
	payload, err := json.Marshal(assets)
	if err != nil {
		return fmt.Errorf("marshal checkpoint assets: %w", err)
	}
	_, err = db.Exec(`INSERT INTO checkpoint_assets(checkpoint_id, slot, payload, count, created_at)
		VALUES (?, ?, ?, ?, ?)`, id, slot, string(payload), len(assets), now)
	return err
}

// loadCheckpointAssetRows 按写入顺序还原资产，并顺带重建 stage 快照视图。
func loadCheckpointAssetRows(db *sql.DB, id string) ([]*models.Asset, map[string][]*models.Asset, error) {
	rows, err := db.Query(`SELECT slot, payload FROM checkpoint_assets WHERE checkpoint_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var aggregate []*models.Asset
	stage := make(map[string][]*models.Asset)
	for rows.Next() {
		var slot, payload string
		if err := rows.Scan(&slot, &payload); err != nil {
			return nil, nil, err
		}
		batch := make([]*models.Asset, 0)
		if err := json.Unmarshal([]byte(payload), &batch); err != nil {
			continue
		}
		aggregate = append(aggregate, batch...)
		if slot != "" {
			// 每个 slot 至多一行（写入前先删），直接赋值即可。
			stage[slot] = batch
		}
	}
	return aggregate, stage, rows.Err()
}

func SaveTaskCheckpoint(id string, request any) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	b, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("marshal checkpoint request: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = db.Exec(`INSERT INTO task_checkpoints (id, request, status, source_states, done_targets, stage_states, stage_assets, assets, created_at, updated_at) VALUES (?, ?, 'running', '{}', '[]', '{}', '{}', '[]', ?, ?) ON CONFLICT(id) DO UPDATE SET request=excluded.request, status='running', updated_at=excluded.updated_at`, id, string(b), now, now)
	if err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	return nil
}

// UpdateTaskCheckpointSource records one completed source and appends its
// assets. The operation is idempotent for the same task/source retry.
//
// 传 assets == nil 走廉价路径：只改 source_states，完全不碰 assets 大对象。
// 多目标批量必须这么调——assets 那一列会随采集进度线性变大（实测 105 个目标时
// 已经 4MB / 15446 条），而这个函数每收到一个 source 结果就要把它整个读出来、
// 反序列化、追加、再序列化写回，全程还持着 checkpointMu 这把全局锁。
// 724 目标 x 18 源 = 13032 次这样的读改写，成本是 O(n²)，实测单次序列化在 4MB 时
// 就要 94ms，外推到 27MB 是 ~700ms —— 采集后半段这把锁会先于网络饱和，
// 目标级并行加再多路也只是让 worker 排队等锁。多目标改由
// CompleteTaskCheckpointTarget 在每个目标跑完时写一次（724 次，少 18 倍）。
func UpdateTaskCheckpointSource(id, source string, state CheckpointSourceState, assets []*models.Asset) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if len(assets) == 0 {
		var statesJSON string
		if err := db.QueryRow(`SELECT source_states FROM task_checkpoints WHERE id = ?`, id).Scan(&statesJSON); err != nil {
			return fmt.Errorf("load checkpoint %s: %w", id, err)
		}
		states := make(map[string]CheckpointSourceState)
		_ = json.Unmarshal([]byte(statesJSON), &states)
		states[source] = state
		newStates, _ := json.Marshal(states)
		_, err = db.Exec(`UPDATE task_checkpoints SET source_states = ?, updated_at = ? WHERE id = ?`, string(newStates), now, id)
		return err
	}
	if err := migrateCheckpointAssetsLocked(db, id); err != nil {
		return err
	}
	var statesJSON string
	if err := db.QueryRow(`SELECT source_states FROM task_checkpoints WHERE id = ?`, id).Scan(&statesJSON); err != nil {
		return fmt.Errorf("load checkpoint %s: %w", id, err)
	}
	states := make(map[string]CheckpointSourceState)
	_ = json.Unmarshal([]byte(statesJSON), &states)
	states[source] = state
	newStates, _ := json.Marshal(states)
	if err := appendCheckpointAssetsLocked(db, id, "", assets, now); err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE task_checkpoints SET source_states = ?, updated_at = ? WHERE id = ?`, string(newStates), now, id)
	return err
}

// CompleteTaskCheckpointTarget 记录“这个目标已经完整跑完”，并把它的资产一次性
// 追加进去。多目标批量断点续跑就靠它：恢复时把 done_targets 里的目标整个跳过。
//
// 为什么按目标而不是按源记：source_states 的 key 只有 source 名，第二个目标的
// quake 会直接盖掉第一个目标的 quake，跑到 112 个目标时那里始终只有 18 条，
// 根本表达不了“724 个里跑完了哪些”。以前恢复时只从 sources 里剔已完成的源、
// targets 一个不剔，剔完还常常剔成空列表，而空列表在 buildRunnerConfig 里等于
// “用配置里的全部源”—— 于是中断一次就从第 1 个目标重头再来，还可能比原来跑更多源。
//
// target 重复提交是幂等的（同名只留一份），因为恢复后重跑的目标可能与旧记录重合。
// assets 传 nil 表示“资产已经由 UpdateTaskCheckpointSource 逐源写过了”（单目标路径），
// 此时只登记目标名，不重复追加。
func CompleteTaskCheckpointTarget(id, target string, assets []*models.Asset) error {
	return CompleteTaskCheckpointTargetWithWarning(id, target, assets, "")
}

// All source attempts have returned, even if one provider failed. Preserve
// their partial assets and warning instead of restarting every provider after
// a later process restart. Explicit source retries remain separate work.
func CompleteTaskCheckpointTargetWithWarning(id, target string, assets []*models.Asset, warning string) error {
	if strings.TrimSpace(target) == "" {
		return nil
	}
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if warning != "" {
		var statesJSON string
		if err = db.QueryRow(`SELECT source_states FROM task_checkpoints WHERE id=?`, id).Scan(&statesJSON); err != nil {
			return err
		}
		states := map[string]CheckpointSourceState{}
		_ = json.Unmarshal([]byte(statesJSON), &states)
		states["target-warning:"+target] = CheckpointSourceState{Status: "error", Reason: "partial_source_results", Target: target, Count: len(assets), Error: warning, Retryable: true, UpdatedAt: now}
		encoded, _ := json.Marshal(states)
		if _, err = db.Exec(`UPDATE task_checkpoints SET source_states=? WHERE id=?`, string(encoded), id); err != nil {
			return err
		}
	}
	if len(assets) == 0 {
		var doneJSON string
		if err := db.QueryRow(`SELECT done_targets FROM task_checkpoints WHERE id = ?`, id).Scan(&doneJSON); err != nil {
			return fmt.Errorf("load checkpoint %s: %w", id, err)
		}
		newDone, changed := appendUniqueTarget(doneJSON, target)
		if !changed {
			return nil
		}
		_, err = db.Exec(`UPDATE task_checkpoints SET done_targets = ?, updated_at = ? WHERE id = ?`, newDone, now, id)
		return err
	}
	if err := migrateCheckpointAssetsLocked(db, id); err != nil {
		return err
	}
	var doneJSON string
	if err := db.QueryRow(`SELECT done_targets FROM task_checkpoints WHERE id = ?`, id).Scan(&doneJSON); err != nil {
		return fmt.Errorf("load checkpoint %s: %w", id, err)
	}
	newDone, changed := appendUniqueTarget(doneJSON, target)
	if !changed {
		// 同一个目标重复提交：资产已经记过，再追加就是重复计数。
		return nil
	}
	if err := appendCheckpointAssetsLocked(db, id, "", assets, now); err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE task_checkpoints SET done_targets = ?, updated_at = ? WHERE id = ?`, newDone, now, id)
	return err
}

// appendUniqueTarget 把 target 并进 JSON 数组，返回新 JSON 和“是否真的加进去了”。
func appendUniqueTarget(doneJSON, target string) (string, bool) {
	done := make([]string, 0, 8)
	_ = json.Unmarshal([]byte(doneJSON), &done)
	for _, t := range done {
		if t == target {
			return doneJSON, false
		}
	}
	done = append(done, target)
	b, _ := json.Marshal(done)
	return string(b), true
}

// UpdateTaskCheckpointStage records the latest result of one active-chain
// stage. Stage assets are kept separately and the matching previous snapshot
// is removed from the aggregate before the replacement is appended. This
// keeps repeated stage retries bounded while remaining readable by older
// recovery code that only consumes the aggregate assets field.
func UpdateTaskCheckpointStage(id, stageKey string, state CheckpointSourceState, assets []*models.Asset) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	if err := migrateCheckpointAssetsLocked(db, id); err != nil {
		return err
	}
	var statesJSON string
	if err := db.QueryRow(`SELECT stage_states FROM task_checkpoints WHERE id = ?`, id).Scan(&statesJSON); err != nil {
		return fmt.Errorf("load checkpoint %s: %w", id, err)
	}
	states := make(map[string]CheckpointSourceState)
	_ = json.Unmarshal([]byte(statesJSON), &states)
	states[stageKey] = state
	newStates, _ := json.Marshal(states)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	// 旧快照靠 slot 整行替换，不再需要从聚合里逐条比对删除（那是 O(全部资产)）。
	if err := appendCheckpointAssetsLocked(db, id, stageKey, assets, now); err != nil {
		return err
	}
	_, err = db.Exec(`UPDATE task_checkpoints SET stage_states = ?, updated_at = ? WHERE id = ?`, string(newStates), now, id)
	return err
}

func removeCheckpointAssetCopies(all, remove []*models.Asset) []*models.Asset {
	if len(all) == 0 || len(remove) == 0 {
		return all
	}
	counts := make(map[string]int, len(remove))
	for _, asset := range remove {
		key, err := json.Marshal(asset)
		if err != nil {
			continue
		}
		counts[string(key)]++
	}
	if len(counts) == 0 {
		return all
	}
	out := make([]*models.Asset, 0, len(all))
	for _, asset := range all {
		key, err := json.Marshal(asset)
		if err == nil && counts[string(key)] > 0 {
			counts[string(key)]--
			continue
		}
		out = append(out, asset)
	}
	return out
}

// MarkTaskCheckpointRunning 把续跑的 checkpoint 状态改回 running，但**不动 request**。
//
// 续跑不能走 SaveTaskCheckpoint：那会把 request 覆盖成裁剪后的余量，原始目标列表就丢了。
// 但状态也不能一直停在 interrupted——那一列在整轮运行期间都是假的，
// ListRunningTaskCheckpoints 和界面都据此判断"这个任务是不是还活着"。
func MarkTaskCheckpointRunning(id string) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`UPDATE task_checkpoints SET status = 'running', updated_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

func FinishTaskCheckpoint(id, status string) error {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`UPDATE task_checkpoints SET status = ?, updated_at = ? WHERE id = ?`, status, time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

// taskCheckpointColumns 是完整读法（含两个老的大 JSON 列）。
const taskCheckpointColumns = `SELECT id, request, status, source_states, done_targets,
	stage_states, stage_assets, assets, created_at, updated_at`

// taskCheckpointMetaColumns 把两个资产列替换成空字面量，一个字节都不读。
const taskCheckpointMetaColumns = `SELECT id, request, status, source_states, done_targets,
	stage_states, '{}', '[]', created_at, updated_at`

// LoadTaskCheckpoint 读完整 checkpoint，包含全部资产。只有真正要用资产的地方
// （续跑时把已采到的资产接着往下走）才该用它——资产量可能是 GB 级。
// 只想看状态就用 LoadTaskCheckpointMeta，只想要某个 stage 的快照用
// LoadTaskCheckpointStageAssets。
func LoadTaskCheckpoint(id string) (TaskCheckpoint, error) {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return TaskCheckpoint{}, err
	}
	defer db.Close()
	cp, err := scanTaskCheckpoint(db.QueryRow(taskCheckpointColumns+` FROM task_checkpoints WHERE id = ?`, id))
	if err != nil {
		return cp, err
	}
	err = mergeCheckpointAssetRows(db, &cp)
	return cp, err
}

// LoadTaskCheckpointMeta 只读状态类字段（source_states / stage_states / done_targets），
// 完全不加载资产。
func LoadTaskCheckpointMeta(id string) (TaskCheckpoint, error) {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return TaskCheckpoint{}, err
	}
	defer db.Close()
	return scanTaskCheckpoint(db.QueryRow(taskCheckpointMetaColumns+` FROM task_checkpoints WHERE id = ?`, id))
}

// LoadTaskCheckpointStageAssets 只取一个 stage 的快照，不加载其余资产。
func LoadTaskCheckpointStageAssets(id, stageKey string) ([]*models.Asset, error) {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var payload string
	err = db.QueryRow(`SELECT payload FROM checkpoint_assets WHERE checkpoint_id = ? AND slot = ?`, id, stageKey).Scan(&payload)
	if err == nil {
		out := make([]*models.Asset, 0)
		_ = json.Unmarshal([]byte(payload), &out)
		return out, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// 行表里没有：可能是升级前写的 checkpoint，还没被拆过，只存在于老列里。
	var stageAssetsJSON string
	if err := db.QueryRow(`SELECT stage_assets FROM task_checkpoints WHERE id = ?`, id).Scan(&stageAssetsJSON); err != nil {
		return nil, err
	}
	stage := make(map[string][]*models.Asset)
	_ = json.Unmarshal([]byte(stageAssetsJSON), &stage)
	return stage[stageKey], nil
}

// ListRunningTaskCheckpoints 供启动恢复使用，只需要 id / request / 状态，
// 因此走 meta 读法。以前它会把每个待恢复运行的全部资产读进内存——两轮加起来
// 107MB 已经够呛，124 源跑满是 GB 级，启动即 OOM。
func ListRunningTaskCheckpoints() ([]TaskCheckpoint, error) {
	checkpointMu.Lock()
	defer checkpointMu.Unlock()
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(taskCheckpointMetaColumns + ` FROM task_checkpoints
		WHERE status IN ('running','interrupted') ORDER BY updated_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCheckpoint
	for rows.Next() {
		cp, err := scanTaskCheckpoint(rows)
		if err == nil {
			out = append(out, cp)
		}
	}
	return out, nil
}

// mergeCheckpointAssetRows 把行表里的资产接到老列读出来的内容后面。
//
// 老列在第一次写入时会被 migrateCheckpointAssetsLocked 清空，此后恒为空；但升级前
// 留下、且升级后一次都没被写过的 checkpoint 仍然只存在于老列里，所以两边都要读。
func mergeCheckpointAssetRows(db *sql.DB, cp *TaskCheckpoint) error {
	aggregate, stage, err := loadCheckpointAssetRows(db, cp.ID)
	if err != nil {
		return err
	}
	cp.Assets = append(cp.Assets, aggregate...)
	for key, batch := range stage {
		cp.StageAssets[key] = batch
	}
	return nil
}

func scanTaskCheckpoint(row interface{ Scan(...any) error }) (TaskCheckpoint, error) {
	var cp TaskCheckpoint
	var statesJSON, doneTargetsJSON, stageStatesJSON, stageAssetsJSON, assetsJSON, createdAt, updatedAt string
	if err := row.Scan(&cp.ID, &cp.Request, &cp.Status, &statesJSON, &doneTargetsJSON, &stageStatesJSON, &stageAssetsJSON, &assetsJSON, &createdAt, &updatedAt); err != nil {
		return cp, err
	}
	cp.SourceStates = make(map[string]CheckpointSourceState)
	cp.StageStates = make(map[string]CheckpointSourceState)
	cp.StageAssets = make(map[string][]*models.Asset)
	_ = json.Unmarshal([]byte(doneTargetsJSON), &cp.DoneTargets)
	_ = json.Unmarshal([]byte(statesJSON), &cp.SourceStates)
	_ = json.Unmarshal([]byte(stageStatesJSON), &cp.StageStates)
	_ = json.Unmarshal([]byte(stageAssetsJSON), &cp.StageAssets)
	_ = json.Unmarshal([]byte(assetsJSON), &cp.Assets)
	cp.CreatedAt = parseDBTime(createdAt)
	cp.UpdatedAt = parseDBTime(updatedAt)
	return cp, nil
}

// tableColumns 列出某个表已有的列名（小写化）。
func tableColumns(db *sql.DB, table string) (map[string]struct{}, error) {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]struct{}, 16)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[name] = struct{}{}
	}
	return out, nil
}

// SaveSession 保存会话与资产快照（仅 deduped 视图，向后兼容老调用）。
func SaveSession(name, query, targets string, assets []*models.Asset, meta map[string]any) (int, error) {
	return SaveSessionWithRaw(name, query, targets, assets, nil, meta)
}

func SaveSessionForProject(projectID int, name, query, targets string, assets []*models.Asset, meta map[string]any) (int, error) {
	return SaveSessionWithRawForProject(projectID, name, query, targets, assets, nil, meta)
}

// SaveSessionWithRaw 同时保存 deduped 视图（is_raw=0）和原始堆（is_raw=1）。
// 当 raw == nil 或 len(raw) == 0 时，等价于 SaveSession。
// 注意 asset_count 只记录 deduped 视图的条数，与历史口径一致。
func SaveSessionWithRaw(name, query, targets string, assets, raw []*models.Asset, meta map[string]any) (int, error) {
	return saveSessionWithRawForProject(nil, name, query, targets, assets, raw, meta)
}

func SaveSessionWithRawForProject(projectID int, name, query, targets string, assets, raw []*models.Asset, meta map[string]any) (int, error) {
	if projectID <= 0 {
		return 0, ErrProjectNotFound
	}
	return saveSessionWithRawForProject(&projectID, name, query, targets, assets, raw, meta)
}

func saveSessionWithRawForProject(projectID *int, name, query, targets string, assets, raw []*models.Asset, meta map[string]any) (int, error) {
	db, err := openDB()
	if err != nil {
		return 0, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()
	if projectID != nil {
		if _, err := projectByID(tx, *projectID); err != nil {
			return 0, err
		}
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return 0, fmt.Errorf("marshal session metadata: %w", err)
	}
	metaStr := string(metaBytes)
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := tx.Exec(
		`INSERT INTO sessions (project_id, name, query, targets, asset_count, meta, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		projectID, name, query, targets, len(assets), metaStr, now,
	)
	if err != nil {
		return 0, fmt.Errorf("insert session: %w", err)
	}
	sessionID, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read session id: %w", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO assets (session_id, data, created_at, is_raw) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("prepare stmt: %w", err)
	}
	defer stmt.Close()
	insert := func(list []*models.Asset, isRaw int) error {
		for _, a := range list {
			data, err := json.Marshal(a)
			if err != nil {
				return fmt.Errorf("marshal session asset: %w", err)
			}
			if _, err := stmt.Exec(sessionID, string(data), now, isRaw); err != nil {
				return fmt.Errorf("insert session asset: %w", err)
			}
		}
		return nil
	}
	if err := insert(assets, 0); err != nil {
		return 0, err
	}
	if len(raw) > 0 {
		if err := insert(raw, 1); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit tx: %w", err)
	}
	return int(sessionID), nil
}

func scanSession(row interface{ Scan(...any) error }) (Session, error) {
	var session Session
	var projectID sql.NullInt64
	var assetCount sql.NullInt64
	var name, query, targets, meta, notes sql.NullString
	var createdAt string
	if err := row.Scan(
		&session.ID, &projectID, &name, &query, &targets,
		&assetCount, &meta, &notes, &createdAt,
	); err != nil {
		return session, err
	}
	if projectID.Valid {
		value := int(projectID.Int64)
		session.ProjectID = &value
	}
	session.Name = name.String
	session.AssetCount = int(assetCount.Int64)
	session.Query = query.String
	session.Targets = targets.String
	session.Meta = meta.String
	session.Notes = notes.String
	session.CreatedAt = parseDBTime(createdAt)
	return session, nil
}

// ListSessions 列出所有会话
func ListSessions() ([]Session, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT id,project_id,name,query,targets,asset_count,meta,
		COALESCE(notes,''),created_at FROM sessions ORDER BY created_at DESC,id DESC`)
	if err != nil {
		return nil, fmt.Errorf("query sessions: %w", err)
	}
	defer rows.Close()
	sessions := make([]Session, 0)
	for rows.Next() {
		session, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return sessions, nil
}

// ListSessionsPage returns one bounded page without loading the full history.
func ListSessionsPage(page, pageSize int) (SessionPage, error) {
	return listSessionsPage(nil, page, pageSize)
}

func ListProjectSessions(projectID, page, pageSize int) (SessionPage, error) {
	if projectID <= 0 {
		return SessionPage{}, ErrProjectNotFound
	}
	return listSessionsPage(&projectID, page, pageSize)
}

func listSessionsPage(projectID *int, page, pageSize int) (SessionPage, error) {
	page, pageSize = normalizePage(page, pageSize)
	db, err := openDB()
	if err != nil {
		return SessionPage{}, err
	}
	defer db.Close()
	if projectID != nil {
		if _, err := projectByID(db, *projectID); err != nil {
			return SessionPage{}, err
		}
	}
	var total int
	var rows *sql.Rows
	if projectID == nil {
		err = db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&total)
	} else {
		err = db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE project_id=?`, *projectID).Scan(&total)
	}
	if err != nil {
		return SessionPage{}, fmt.Errorf("count sessions: %w", err)
	}
	offset := (page - 1) * pageSize
	if projectID == nil {
		rows, err = db.Query(`SELECT id,project_id,name,query,targets,asset_count,meta,
			COALESCE(notes,''),created_at FROM sessions
			ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`, pageSize, offset)
	} else {
		rows, err = db.Query(`SELECT id,project_id,name,query,targets,asset_count,meta,
			COALESCE(notes,''),created_at FROM sessions WHERE project_id=?
			ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`, *projectID, pageSize, offset)
	}
	if err != nil {
		return SessionPage{}, fmt.Errorf("query sessions page: %w", err)
	}
	defer rows.Close()
	items := make([]Session, 0, pageSize)
	for rows.Next() {
		session, err := scanSession(rows)
		if err != nil {
			return SessionPage{}, fmt.Errorf("scan session: %w", err)
		}
		items = append(items, session)
	}
	if err := rows.Err(); err != nil {
		return SessionPage{}, fmt.Errorf("iterate sessions: %w", err)
	}
	totalPages := 0
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}
	return SessionPage{Items: items, Page: page, PageSize: pageSize, Total: total, TotalPages: totalPages}, nil
}

// parseDBTime parses a created_at value persisted as TEXT. It accepts the
// RFC3339 form this package writes as well as the "YYYY-MM-DD HH:MM:SS" layout
// left behind by the legacy Python version. Unparseable/empty values yield the
// zero time rather than dropping the row.
func parseDBTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// UpdateSessionNotes 更新某个会话的备注。
func UpdateSessionNotes(sessionID int, notes string) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	res, err := db.Exec(`UPDATE sessions SET notes = ? WHERE id = ?`, notes, sessionID)
	if err != nil {
		return fmt.Errorf("update notes: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("session %d not found", sessionID)
	}
	return nil
}

// GetSession retrieves one saved session's metadata without loading assets.
func GetSession(sessionID int) (Session, error) {
	db, err := openDB()
	if err != nil {
		return Session{}, err
	}
	defer db.Close()
	return scanSession(db.QueryRow(`SELECT id,project_id,name,query,targets,asset_count,meta,COALESCE(notes,''),created_at FROM sessions WHERE id=?`, sessionID))
}

// LoadSession 加载会话的 deduped 视图（is_raw=0）。
// 兼容老库：当一条 raw 记录都没有时（is_raw 全为 0/NULL），与原行为完全一致。
func LoadSession(sessionID int) ([]*models.Asset, error) {
	return loadSessionFiltered(sessionID, 0)
}

// LoadSessionRaw 加载会话的原始堆（is_raw=1）。
// 若没有任何 raw 记录（老库 / 旧会话），则回退到 deduped 视图，调用方可凭返回行数判断。
func LoadSessionRaw(sessionID int) ([]*models.Asset, error) {
	raw, err := loadSessionFiltered(sessionID, 1)
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		return raw, nil
	}
	// 老会话没存 raw，回退到 deduped
	return LoadSession(sessionID)
}

func loadSessionFiltered(sessionID, isRaw int) ([]*models.Asset, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT data FROM assets WHERE session_id = ? AND is_raw = ? ORDER BY id`, sessionID, isRaw)
	if err != nil {
		return nil, fmt.Errorf("query assets: %w", err)
	}
	defer rows.Close()
	var assets []*models.Asset
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			continue
		}
		var a models.Asset
		if err := json.Unmarshal([]byte(data), &a); err != nil {
			continue
		}
		assets = append(assets, &a)
	}
	return assets, nil
}

// DeleteSession 删除会话（级联删除资产）
func DeleteSession(sessionID int) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`DELETE FROM sessions WHERE id = ?`, sessionID)
	if err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}
