package core

import (
	"bytes"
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
)

const (
	maxAssetXOutboxPayloadBytes = 64 << 20
	maxAssetXOutboxAttempts     = 10
	assetXOutboxBaseBackoff     = 5 * time.Second
	assetXOutboxMaxBackoff      = time.Hour
)

var (
	ErrAssetXOutboxNotFound = errors.New("AssetX outbox item not found")
	ErrAssetXOutboxState    = errors.New("invalid AssetX outbox item state")
)

type AssetXOutboxItem struct {
	ID          int64           `json:"id"`
	Kind        string          `json:"kind"`
	Payload     json.RawMessage `json:"-"`
	DedupHash   string          `json:"dedup_hash"`
	Status      string          `json:"status"`
	Attempts    int             `json:"attempts"`
	AvailableAt time.Time       `json:"available_at"`
	LeaseUntil  *time.Time      `json:"lease_until,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	DeliveredAt *time.Time      `json:"delivered_at,omitempty"`
}

type AssetXOutboxPage struct {
	Items      []AssetXOutboxItem `json:"items"`
	Page       int                `json:"page"`
	PageSize   int                `json:"page_size"`
	Total      int                `json:"total"`
	TotalPages int                `json:"total_pages"`
}

type AssetXOutboxStats struct {
	Pending         int        `json:"pending"`
	Processing      int        `json:"processing"`
	Failed          int        `json:"failed"`
	Delivered       int        `json:"delivered"`
	Dead            int        `json:"dead"`
	Due             int        `json:"due"`
	OldestPendingAt *time.Time `json:"oldest_pending_at,omitempty"`
}

var assetXOutboxKinds = map[string]struct{}{
	"ingest": {}, "rule_matches": {},
}

var assetXOutboxStatuses = map[string]struct{}{
	"pending": {}, "processing": {}, "failed": {}, "delivered": {}, "dead": {},
}

func sortableDBTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
}

func canonicalJSON(value json.RawMessage) ([]byte, error) {
	if len(value) == 0 || len(value) > maxAssetXOutboxPayloadBytes {
		return nil, fmt.Errorf("AssetX outbox payload must contain JSON within %d bytes", maxAssetXOutboxPayloadBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("AssetX outbox payload must be valid JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("AssetX outbox payload must contain one JSON value")
	}
	canonical, err := json.Marshal(decoded)
	if err != nil {
		return nil, fmt.Errorf("canonicalize AssetX outbox payload: %w", err)
	}
	if len(canonical) > maxAssetXOutboxPayloadBytes {
		return nil, fmt.Errorf("AssetX outbox payload exceeds %d bytes", maxAssetXOutboxPayloadBytes)
	}
	return canonical, nil
}

func normalizeAssetXOutboxInput(kind string, payload json.RawMessage, dedupHash string) (string, json.RawMessage, string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if _, ok := assetXOutboxKinds[kind]; !ok {
		return "", nil, "", fmt.Errorf("invalid AssetX outbox kind %q", kind)
	}
	canonical, err := canonicalJSON(payload)
	if err != nil {
		return "", nil, "", err
	}
	dedupHash = strings.ToLower(strings.TrimSpace(dedupHash))
	if dedupHash == "" {
		digest := sha256.Sum256(append(append([]byte(kind), 0), canonical...))
		dedupHash = hex.EncodeToString(digest[:])
	} else {
		if len(dedupHash) > 128 {
			return "", nil, "", fmt.Errorf("AssetX outbox dedup hash exceeds 128 bytes")
		}
		for _, char := range dedupHash {
			if (char < '0' || char > '9') && (char < 'a' || char > 'f') && char != '-' && char != '_' && char != ':' {
				return "", nil, "", fmt.Errorf("AssetX outbox dedup hash contains invalid characters")
			}
		}
	}
	return kind, json.RawMessage(canonical), dedupHash, nil
}

func scanAssetXOutboxItem(row interface{ Scan(...any) error }) (AssetXOutboxItem, error) {
	var item AssetXOutboxItem
	var payload []byte
	var availableAt, createdAt, updatedAt string
	var leaseUntil, deliveredAt sql.NullString
	err := row.Scan(&item.ID, &item.Kind, &payload, &item.DedupHash, &item.Status, &item.Attempts,
		&availableAt, &leaseUntil, &item.LastError, &createdAt, &updatedAt, &deliveredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrAssetXOutboxNotFound
	}
	if err != nil {
		return item, err
	}
	// The payload is an opaque, encrypted JSON envelope at the server layer.
	// Do not reject a legacy/corrupt row while claiming it: the worker must be
	// able to classify decryption/decoding failures and move the row to dead
	// instead of leaving a processing lease stranded.
	item.Payload = append(json.RawMessage(nil), payload...)
	item.AvailableAt = parseDBTime(availableAt)
	item.CreatedAt = parseDBTime(createdAt)
	item.UpdatedAt = parseDBTime(updatedAt)
	if leaseUntil.Valid {
		value := parseDBTime(leaseUntil.String)
		item.LeaseUntil = &value
	}
	if deliveredAt.Valid {
		value := parseDBTime(deliveredAt.String)
		item.DeliveredAt = &value
	}
	return item, nil
}

func scanAssetXOutboxMetadata(row interface{ Scan(...any) error }) (AssetXOutboxItem, error) {
	var item AssetXOutboxItem
	var availableAt, createdAt, updatedAt string
	var leaseUntil, deliveredAt sql.NullString
	err := row.Scan(&item.ID, &item.Kind, &item.DedupHash, &item.Status, &item.Attempts,
		&availableAt, &leaseUntil, &item.LastError, &createdAt, &updatedAt, &deliveredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrAssetXOutboxNotFound
	}
	if err != nil {
		return item, err
	}
	item.AvailableAt = parseDBTime(availableAt)
	item.CreatedAt = parseDBTime(createdAt)
	item.UpdatedAt = parseDBTime(updatedAt)
	if leaseUntil.Valid {
		value := parseDBTime(leaseUntil.String)
		item.LeaseUntil = &value
	}
	if deliveredAt.Valid {
		value := parseDBTime(deliveredAt.String)
		item.DeliveredAt = &value
	}
	return item, nil
}

const assetXOutboxSelectColumns = `id,kind,payload,dedup_hash,status,attempts,available_at,
	lease_until,last_error,created_at,updated_at,delivered_at`

const assetXOutboxMetadataColumns = `id,kind,dedup_hash,status,attempts,available_at,
	lease_until,last_error,created_at,updated_at,delivered_at`

func EnqueueAssetXOutbox(kind string, payload json.RawMessage, dedupHash string) (AssetXOutboxItem, error) {
	kind, payload, dedupHash, err := normalizeAssetXOutboxInput(kind, payload, dedupHash)
	if err != nil {
		return AssetXOutboxItem{}, err
	}
	db, err := openDB()
	if err != nil {
		return AssetXOutboxItem{}, err
	}
	defer db.Close()
	now := sortableDBTime(time.Now())
	_, err = db.Exec(`INSERT INTO assetx_outbox_content(kind,payload,dedup_hash,status,attempts,available_at,
		lease_until,last_error,created_at,updated_at,delivered_at)
		VALUES(?,?,?,'pending',0,?,NULL,'',?,?,NULL)
		ON CONFLICT(kind,dedup_hash) DO NOTHING`, kind, []byte(payload), dedupHash, now, now, now)
	if err != nil {
		return AssetXOutboxItem{}, fmt.Errorf("enqueue AssetX outbox item: %w", err)
	}
	item, err := scanAssetXOutboxItem(db.QueryRow(`SELECT `+assetXOutboxSelectColumns+
		` FROM assetx_outbox WHERE kind=? AND dedup_hash=?`, kind, dedupHash))
	if err != nil {
		return AssetXOutboxItem{}, fmt.Errorf("load enqueued AssetX outbox item: %w", err)
	}
	return item, nil
}

// ClaimDueAssetXOutbox atomically leases a bounded batch. The UPDATE subquery
// also makes expired processing leases recoverable without a separate sweep.
func ClaimDueAssetXOutbox(limit int, lease time.Duration) ([]AssetXOutboxItem, error) {
	if limit <= 0 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	if lease <= 0 {
		lease = time.Minute
	}
	if lease > 24*time.Hour {
		lease = 24 * time.Hour
	}
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	nowTime := time.Now().UTC()
	now := sortableDBTime(nowTime)
	leaseUntil := sortableDBTime(nowTime.Add(lease))
	rows, err := db.Query(`UPDATE assetx_outbox_state SET status='processing',attempts=attempts+1,
		lease_until=?,updated_at=? WHERE id IN (
			SELECT id FROM assetx_outbox_state WHERE
				(status IN ('pending','failed') AND available_at<=?) OR
				(status='processing' AND (lease_until IS NULL OR lease_until<=?))
			ORDER BY available_at,id LIMIT ?
		) RETURNING `+assetXOutboxMetadataColumns, leaseUntil, now, now, now, limit)
	if err != nil {
		return nil, fmt.Errorf("claim AssetX outbox items: %w", err)
	}
	defer rows.Close()
	items := make([]AssetXOutboxItem, 0, limit)
	for rows.Next() {
		item, err := scanAssetXOutboxMetadata(rows)
		if err != nil {
			return nil, fmt.Errorf("scan claimed AssetX outbox item: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate claimed AssetX outbox items: %w", err)
	}
	// Finalize the UPDATE and release SQLite's writer before reading any
	// potentially multi-megabyte payloads from the independent content table.
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for index := range items {
		var payload []byte
		if err := db.QueryRow(`SELECT payload FROM assetx_outbox_content WHERE id=?`, items[index].ID).Scan(&payload); err != nil {
			return nil, fmt.Errorf("load claimed outbox payload: %w", err)
		}
		items[index].Payload = append(json.RawMessage(nil), payload...)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

func MarkAssetXOutboxDelivered(id int64) error {
	if id <= 0 {
		return ErrAssetXOutboxNotFound
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	now := sortableDBTime(time.Now())
	res, err := db.Exec(`UPDATE assetx_outbox_state SET status='delivered',lease_until=NULL,last_error='',
		delivered_at=?,updated_at=? WHERE id=? AND status='processing'`, now, now, id)
	if err != nil {
		return fmt.Errorf("mark AssetX outbox item delivered: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return assetXOutboxMissingOrState(db, id)
	}
	return nil
}

// Persist the acknowledged cursor while retaining the same leased row. A
// retry resumes the next batch instead of replaying the entire saved session.
func UpdateAssetXOutboxPayload(id int64, payload json.RawMessage) error {
	canonical, err := canonicalJSON(payload)
	if err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	now := time.Now()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`UPDATE assetx_outbox_state SET updated_at=?,lease_until=? WHERE id=? AND status='processing'`,
		sortableDBTime(now), sortableDBTime(now.Add(5*time.Minute)), id)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrAssetXOutboxState
	}
	if _, err := tx.Exec(`UPDATE assetx_outbox_content SET payload=? WHERE id=?`, string(canonical), id); err != nil {
		return err
	}
	return tx.Commit()
}

func assetXOutboxMissingOrState(db *sql.DB, id int64) error {
	var exists int
	if err := db.QueryRow(`SELECT 1 FROM assetx_outbox_state WHERE id=?`, id).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return ErrAssetXOutboxNotFound
	} else if err != nil {
		return err
	}
	return ErrAssetXOutboxState
}

func assetXOutboxBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	backoff := assetXOutboxBaseBackoff
	for index := 1; index < attempt && backoff < assetXOutboxMaxBackoff; index++ {
		backoff *= 2
		if backoff > assetXOutboxMaxBackoff {
			backoff = assetXOutboxMaxBackoff
		}
	}
	return backoff
}

func MarkAssetXOutboxFailed(id int64, failure string, retryAfter time.Duration) error {
	failure, err := cleanText("AssetX outbox failure", failure, 16*1024)
	if err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	var attempts int
	var status string
	if err := db.QueryRow(`SELECT attempts,status FROM assetx_outbox_state WHERE id=?`, id).Scan(&attempts, &status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAssetXOutboxNotFound
		}
		return fmt.Errorf("load failed AssetX outbox item: %w", err)
	}
	if status != "processing" {
		return ErrAssetXOutboxState
	}
	nowTime := time.Now().UTC()
	nextStatus := "failed"
	availableAt := nowTime
	if attempts >= maxAssetXOutboxAttempts {
		nextStatus = "dead"
	} else {
		if retryAfter <= 0 {
			retryAfter = assetXOutboxBackoff(attempts)
		}
		if retryAfter > 24*time.Hour {
			retryAfter = 24 * time.Hour
		}
		availableAt = availableAt.Add(retryAfter)
	}
	now := sortableDBTime(nowTime)
	res, err := db.Exec(`UPDATE assetx_outbox_state SET status=?,available_at=?,lease_until=NULL,
		last_error=?,updated_at=? WHERE id=? AND status='processing'`, nextStatus,
		sortableDBTime(availableAt), failure, now, id)
	if err != nil {
		return fmt.Errorf("mark AssetX outbox item failed: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return assetXOutboxMissingOrState(db, id)
	}
	return nil
}

func MarkAssetXOutboxDead(id int64, failure string) error {
	failure, err := cleanText("AssetX outbox fatal failure", failure, 16*1024)
	if err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	now := sortableDBTime(time.Now())
	res, err := db.Exec(`UPDATE assetx_outbox_state SET status='dead',available_at=?,lease_until=NULL,
		last_error=?,updated_at=? WHERE id=? AND status<>'delivered'`, now, failure, now, id)
	if err != nil {
		return fmt.Errorf("mark AssetX outbox item dead: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return assetXOutboxMissingOrState(db, id)
	}
	return nil
}

func RetryAssetXOutbox(id int64) error {
	if id <= 0 {
		return ErrAssetXOutboxNotFound
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	now := sortableDBTime(time.Now())
	res, err := db.Exec(`UPDATE assetx_outbox_state SET status='pending',attempts=0,available_at=?,
		lease_until=NULL,last_error='',delivered_at=NULL,updated_at=?
		WHERE id=? AND status IN ('failed','dead')`, now, now, id)
	if err != nil {
		return fmt.Errorf("retry AssetX outbox item: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return assetXOutboxMissingOrState(db, id)
	}
	return nil
}

func RetryAllAssetXOutbox() (int, error) {
	db, err := openDB()
	if err != nil {
		return 0, err
	}
	defer db.Close()
	// Retrying a large opaque payload can rewrite its SQLite record. A single
	// UPDATE over all old payloads holds the writer for minutes, starving page
	// checkpoints and progress writes. Snapshot IDs, then commit each separately.
	rows, err := db.Query(`SELECT id FROM assetx_outbox_state WHERE status IN ('failed','dead') ORDER BY id`)
	if err != nil {
		return 0, fmt.Errorf("retry all AssetX outbox items: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		now := sortableDBTime(time.Now())
		res, err := db.Exec(`UPDATE assetx_outbox_state SET status='pending',attempts=0,available_at=?,
			lease_until=NULL,last_error='',delivered_at=NULL,updated_at=? WHERE id=? AND status IN ('failed','dead')`, now, now, id)
		if err != nil {
			return count, fmt.Errorf("retry AssetX outbox item %d: %w", id, err)
		}
		affected, _ := res.RowsAffected()
		count += int(affected)
		// Give waiting checkpoint writers a chance to acquire the released
		// lock before the next large row is rewritten.
		time.Sleep(10 * time.Millisecond)
	}
	return count, nil
}

func ListAssetXOutbox(status string, page, pageSize int) (AssetXOutboxPage, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" {
		if _, ok := assetXOutboxStatuses[status]; !ok {
			return AssetXOutboxPage{}, fmt.Errorf("invalid AssetX outbox status %q", status)
		}
	}
	page, pageSize = normalizePage(page, pageSize)
	db, err := openDB()
	if err != nil {
		return AssetXOutboxPage{}, err
	}
	defer db.Close()
	where := ""
	args := make([]any, 0, 3)
	if status != "" {
		where = ` WHERE status=?`
		args = append(args, status)
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assetx_outbox_state`+where, args...).Scan(&total); err != nil {
		return AssetXOutboxPage{}, fmt.Errorf("count AssetX outbox items: %w", err)
	}
	args = append(args, pageSize, (page-1)*pageSize)
	rows, err := db.Query(`SELECT `+assetXOutboxMetadataColumns+` FROM assetx_outbox_state`+where+
		` ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return AssetXOutboxPage{}, fmt.Errorf("list AssetX outbox items: %w", err)
	}
	defer rows.Close()
	items := make([]AssetXOutboxItem, 0, pageSize)
	for rows.Next() {
		item, err := scanAssetXOutboxMetadata(rows)
		if err != nil {
			return AssetXOutboxPage{}, fmt.Errorf("scan AssetX outbox item: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return AssetXOutboxPage{}, fmt.Errorf("iterate AssetX outbox items: %w", err)
	}
	return AssetXOutboxPage{Items: items, Page: page, PageSize: pageSize, Total: total,
		TotalPages: totalPages(total, pageSize)}, nil
}

func GetAssetXOutboxStats() (AssetXOutboxStats, error) {
	db, err := openDB()
	if err != nil {
		return AssetXOutboxStats{}, err
	}
	defer db.Close()
	now := sortableDBTime(time.Now())
	var stats AssetXOutboxStats
	err = db.QueryRow(`SELECT
		COALESCE(SUM(status='pending'),0),COALESCE(SUM(status='processing'),0),
		COALESCE(SUM(status='failed'),0),COALESCE(SUM(status='delivered'),0),
		COALESCE(SUM(status='dead'),0),COALESCE(SUM(
			(status IN ('pending','failed') AND available_at<=?) OR
			(status='processing' AND (lease_until IS NULL OR lease_until<=?))
		),0) FROM assetx_outbox_state`, now, now).Scan(&stats.Pending, &stats.Processing, &stats.Failed,
		&stats.Delivered, &stats.Dead, &stats.Due)
	if err != nil {
		return AssetXOutboxStats{}, fmt.Errorf("summarize AssetX outbox: %w", err)
	}
	var oldest sql.NullString
	if err := db.QueryRow(`SELECT MIN(created_at) FROM assetx_outbox_state WHERE status IN ('pending','failed','processing')`).Scan(&oldest); err != nil {
		return AssetXOutboxStats{}, fmt.Errorf("load oldest AssetX outbox item: %w", err)
	}
	if oldest.Valid {
		value := parseDBTime(oldest.String)
		stats.OldestPendingAt = &value
	}
	return stats, nil
}

func PruneAssetXOutbox(olderThan time.Time) (int, error) {
	if olderThan.IsZero() {
		return 0, fmt.Errorf("AssetX outbox prune cutoff is required")
	}
	db, err := openDB()
	if err != nil {
		return 0, err
	}
	defer db.Close()
	res, err := db.Exec(`DELETE FROM assetx_outbox_content WHERE id IN (SELECT id FROM assetx_outbox_state WHERE status='delivered' AND delivered_at<?)`, sortableDBTime(olderThan))
	if err != nil {
		return 0, fmt.Errorf("prune AssetX outbox: %w", err)
	}
	affected, _ := res.RowsAffected()
	return int(affected), nil
}
