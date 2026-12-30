package hae

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

const maxIngestAssetsPerBatch = 5000
const defaultIngestAssetsPerBatch = 500

// maxIngestBatchBytes 是单批 assets 的近似字节上限，留足余量给 X 端 16MB body 限制
// （还要容纳 task 元数据与 JSON 结构开销）。端点密集的大块按字节切批，避免整批被 413 拒。
const maxIngestBatchBytes = 12 * 1024 * 1024

// IngestTask is the collection-task snapshot associated with an asset batch.
// ExtID should be stable when one task is split across multiple HTTP requests.
type IngestTask struct {
	ExtID    string `json:"ext_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Targets  string `json:"targets,omitempty"`
	Node     string `json:"node,omitempty"`
	Status   string `json:"status,omitempty"`
	Progress *int   `json:"progress,omitempty"`
	Found    *int   `json:"found,omitempty"`
	Raw      any    `json:"raw,omitempty"`
}

// IngestAsset mirrors AssetX's standard AssetIn fields. Extra and Raw retain
// collector-specific evidence without expanding the stable client contract.
type IngestAsset struct {
	Type       string   `json:"type,omitempty"`
	Host       string   `json:"host,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	IP         string   `json:"ip,omitempty"`
	Port       int      `json:"port,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	URL        string   `json:"url,omitempty"`
	Title      string   `json:"title,omitempty"`
	StatusCode int      `json:"status_code,omitempty"`
	BodySize   int64    `json:"body_size,omitempty"`
	Server     string   `json:"server,omitempty"`
	Frameworks []string `json:"frameworks,omitempty"`
	CNAME      string   `json:"cname,omitempty"`
	Cert       any      `json:"cert,omitempty"`
	Org        string   `json:"org,omitempty"`
	Country    string   `json:"country,omitempty"`
	Province   string   `json:"province,omitempty"`
	City       string   `json:"city,omitempty"`
	ASN        string   `json:"asn,omitempty"`
	ICP        string   `json:"icp,omitempty"`
	Risk       string   `json:"risk,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Source     string   `json:"source,omitempty"`
	Vendor     string   `json:"vendor,omitempty"`
	VendorID   int      `json:"vendor_id,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	ScopeID    int      `json:"scope_id,omitempty"`
	TaskID     int      `json:"task_id,omitempty"`
	FirstSeen  string   `json:"first_seen,omitempty"`
	LastSeen   string   `json:"last_seen,omitempty"`
	Extra      any      `json:"extra,omitempty"`
	Raw        any      `json:"raw,omitempty"`
}

type IngestRequest struct {
	Source   string        `json:"source,omitempty"`
	Vendor   string        `json:"vendor,omitempty"`
	VendorID int           `json:"vendor_id,omitempty"`
	Scope    string        `json:"scope,omitempty"`
	Task     *IngestTask   `json:"task,omitempty"`
	Assets   []IngestAsset `json:"assets,omitempty"`
}

type IngestResult struct {
	Inserted int `json:"inserted"`
	Updated  int `json:"updated"`
	Skipped  int `json:"skipped"`
	Rejected int `json:"rejected"`
	Total    int `json:"total"`
	VendorID int `json:"vendor_id,omitempty"`
	ScopeID  int `json:"scope_id,omitempty"`
	TaskID   int `json:"task_id,omitempty"`
}

// Ingest sends assets to AssetX in bounded batches. Task is repeated for every
// batch so AssetX can associate every asset; an ExtID makes those task upserts
// converge on the same task row.
func (c *PlatformClient) Ingest(ctx context.Context, request IngestRequest) (IngestResult, error) {
	return c.IngestWithProgress(ctx, request, 0, IngestResult{}, nil)
}

// IngestWithProgress resumes only after acknowledged batches and keeps the
// final receipt tied to the full original result set. Callers can persist the
// small cursor instead of duplicating a large saved session in their outbox.
func (c *PlatformClient) IngestWithProgress(ctx context.Context, request IngestRequest, offset int, result IngestResult, progress func(int, IngestResult) error) (IngestResult, error) {
	if offset < 0 || offset > len(request.Assets) || result.Inserted+result.Updated+result.Skipped+result.Rejected != offset {
		return result, fmt.Errorf("invalid ingest resume cursor")
	}
	if !c.Enabled() {
		return IngestResult{Total: len(request.Assets), VendorID: request.VendorID}, nil
	}

	task := request.Task
	if task != nil {
		copyTask := *task
		if copyTask.Found == nil {
			found := len(request.Assets)
			copyTask.Found = &found
		}
		copyTask = boundedIngestTask(copyTask)
		task = &copyTask
	}
	// Delivery is independent of collection warnings. Track only stable,
	// terminal task snapshots, so intermediate collection updates never claim
	// that the complete result set has reached the receiver.
	trackDelivery := task != nil && task.ExtID != "" && (task.Status == "done" || task.Status == "failed")
	if trackDelivery {
		task = ingestTaskWithDelivery(task, "pending", len(request.Assets), IngestResult{})
	}

	processed := offset
	noiseSkipped := 0
	for _, asset := range request.Assets[:offset] {
		if invalidJSAssetHostname(asset) {
			noiseSkipped++
		}
	}
	// Old checkpoints can include receiver rejections for these impossible
	// hostnames. Reclassify only the independently identifiable noise; any
	// other rejection remains visible and still prevents a complete receipt.
	if count := min(result.Rejected, noiseSkipped); count > 0 {
		result.Rejected -= count
		result.Skipped += count
		if progress != nil {
			if err := progress(processed, result); err != nil {
				return result, fmt.Errorf("persist noise classification: %w", err)
			}
		}
	}
	send := func(assets []IngestAsset) error {
		validAssets := make([]IngestAsset, 0, len(assets))
		filtered := 0
		for _, asset := range assets {
			if invalidJSAssetHostname(asset) {
				filtered++
			} else {
				validAssets = append(validAssets, asset)
			}
		}
		batchTask := task
		if trackDelivery {
			batchTask = ingestTaskWithDelivery(task, "pending", len(request.Assets), result)
			batchTask = ingestTaskWithNoise(batchTask, noiseSkipped+filtered)
		}
		batchRequest := IngestRequest{
			Source: request.Source, Vendor: request.Vendor, VendorID: request.VendorID,
			Scope: request.Scope, Task: batchTask, Assets: validAssets,
		}
		if c.cfg.Source != "" {
			batchRequest.Source = c.cfg.Source
		}
		var batch IngestResult
		if err := c.postJSONRetry(ctx, "/api/v1/ingest", batchRequest, &batch); err != nil {
			return err
		}
		result.Inserted += batch.Inserted
		result.Updated += batch.Updated
		result.Skipped += batch.Skipped
		result.Rejected += batch.Rejected
		result.Skipped += filtered
		result.Total += batch.Total + filtered
		noiseSkipped += filtered
		if batch.VendorID != 0 {
			result.VendorID = batch.VendorID
		}
		if batch.ScopeID != 0 {
			result.ScopeID = batch.ScopeID
		}
		if batch.TaskID != 0 {
			result.TaskID = batch.TaskID
		}
		processed += len(assets)
		if progress != nil {
			if err := progress(processed, result); err != nil {
				return fmt.Errorf("persist ingest progress: %w", err)
			}
		}
		return nil
	}
	finishDelivery := func() error {
		if !trackDelivery {
			return nil
		}
		status := "delivered"
		if result.Rejected != 0 || result.Inserted+result.Updated+result.Skipped != len(request.Assets) {
			status = "partial"
		}
		final := IngestRequest{
			Source: request.Source,
			Task:   ingestTaskWithNoise(ingestTaskWithDelivery(task, status, len(request.Assets), result), noiseSkipped),
		}
		if c.cfg.Source != "" {
			final.Source = c.cfg.Source
		}
		var acknowledgment IngestResult
		if err := c.postJSONRetry(ctx, "/api/v1/ingest", final, &acknowledgment); err != nil {
			return err
		}
		if result.TaskID == 0 {
			result.TaskID = acknowledgment.TaskID
		}
		return nil
	}

	if len(request.Assets) == 0 {
		if err := send(nil); err != nil {
			return result, err
		}
		if err := finishDelivery(); err != nil {
			return result, err
		}
		return result, nil
	}
	// 按「条数(5000) + 字节(≈12MB)」双上限切批：资产的 Extra（endpoints/js_files）体积
	// 差异极大，端点密集的大块单看条数远不到 5000、累计字节却已破 X 的 16MB body 上限被 413。
	// 逐条累加估算字节，超任一上限即先发当前批；批内至少保留 1 条，保证单条超限也能尝试发出。
	var batch []IngestAsset
	batchBytes := 0
	for i := offset; i < len(request.Assets); i++ {
		sz := estimateAssetBytes(request.Assets[i])
		if len(batch) > 0 && (len(batch) >= c.cfg.IngestBatch || batchBytes+sz > maxIngestBatchBytes) {
			if err := send(batch); err != nil {
				return result, err
			}
			batch = nil
			batchBytes = 0
		}
		batch = append(batch, request.Assets[i])
		batchBytes += sz
	}
	if len(batch) > 0 {
		if err := send(batch); err != nil {
			return result, err
		}
	}
	if err := finishDelivery(); err != nil {
		return result, err
	}
	return result, nil
}

// Publish an explicit delivery receipt without changing the collection status
// or mutating the caller's task metadata. A receipt is sent only after every
// data batch succeeds; rejection counts remain visible as partial delivery.
func ingestTaskWithDelivery(task *IngestTask, status string, expected int, result IngestResult) *IngestTask {
	copyTask := *task
	raw := make(map[string]any)
	if previous, ok := task.Raw.(map[string]any); ok {
		for key, value := range previous {
			raw[key] = value
		}
	} else if task.Raw != nil {
		raw["original"] = task.Raw
	}
	raw["delivery_status"] = status
	raw["delivery_expected"] = expected
	raw["delivery_accepted"] = result.Inserted + result.Updated
	raw["delivery_skipped"] = result.Skipped
	raw["delivery_rejected"] = result.Rejected
	if status == "pending" {
		delete(raw, "delivery_confirmed_at")
	} else {
		raw["delivery_confirmed_at"] = time.Now().UTC().Format(time.RFC3339)
	}
	copyTask.Raw = raw
	return &copyTask
}

// Bound display fields to the receiver's validation contract. Preserve the
// complete original strings in metadata rather than losing task information.
func boundedIngestTask(task IngestTask) IngestTask {
	originals := make(map[string]string)
	for _, field := range []struct {
		name  string
		value *string
		limit int
	}{
		{"ext_id", &task.ExtID, 256},
		{"name", &task.Name, 256},
		{"targets", &task.Targets, 8192},
		{"node", &task.Node, 128},
	} {
		bounded := truncateUTF16(*field.value, field.limit)
		if bounded != *field.value {
			originals[field.name] = *field.value
			if field.name == "ext_id" {
				// Keep distinct long identities distinct for task upserts.
				digest := sha256.Sum256([]byte(*field.value))
				bounded = truncateUTF16(*field.value, field.limit-33) + fmt.Sprintf("-%x", digest[:16])
			}
			*field.value = bounded
		}
	}
	if len(originals) == 0 {
		return task
	}
	raw := make(map[string]any)
	if old, ok := task.Raw.(map[string]any); ok {
		for key, value := range old {
			raw[key] = value
		}
	} else if task.Raw != nil {
		raw["original"] = task.Raw
	}
	if previous, exists := raw["reporter_full_fields"]; exists {
		raw["reporter_previous_full_fields"] = previous
	}
	raw["reporter_full_fields"] = originals
	task.Raw = raw
	return task
}

// JavaScript validators count UTF-16 code units, not UTF-8 bytes or runes.
func truncateUTF16(value string, limit int) string {
	units := 0
	for offset, char := range value {
		width := 1
		if char > 0xffff {
			width = 2
		}
		if units+width > limit {
			return value[:offset]
		}
		units += width
	}
	return value
}

// estimateAssetBytes 用 JSON 序列化长度近似单条资产的传输字节，用于按字节切批；
// 序列化失败时退回一个保守下限，避免把估算当 0 导致整批不切分。
func estimateAssetBytes(a IngestAsset) int {
	b, err := json.Marshal(a)
	if err != nil {
		return 1024
	}
	return len(b) + 2
}
