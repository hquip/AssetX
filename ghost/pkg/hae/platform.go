package hae

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultSyncInterval = 5 * time.Minute
	defaultHTTPTimeout  = 2 * time.Minute
	defaultMatchBatch   = 500
	maxResponseBytes    = 2 << 20
	syncBackoffBase     = 5 * time.Second
	syncBackoffMax      = 5 * time.Minute
)

var sourcePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

type PlatformConfig struct {
	URL          string
	Token        string
	Source       string
	RuleCache    string
	SyncInterval time.Duration
	HTTPTimeout  time.Duration
	MatchBatch   int
	IngestBatch  int
}

type PlatformStatus struct {
	Enabled             bool      `json:"enabled"`
	URL                 string    `json:"url,omitempty"`
	Source              string    `json:"source,omitempty"`
	RuleChecksum        string    `json:"rule_checksum,omitempty"`
	RuleVersion         string    `json:"rule_version,omitempty"`
	RuleCount           int       `json:"rule_count"`
	LoadedRules         int       `json:"loaded_rules"`
	SkippedRules        int       `json:"skipped_rules"`
	RuleContentChecksum string    `json:"rule_content_checksum,omitempty"`
	LastSync            time.Time `json:"last_sync,omitempty"`
	LastSyncAttempt     time.Time `json:"last_sync_attempt,omitempty"`
	NextSyncAttempt     time.Time `json:"next_sync_attempt,omitempty"`
	SyncFailures        int       `json:"sync_failures"`
	LastReport          time.Time `json:"last_report,omitempty"`
	Reported            int64     `json:"reported"`
	Inserted            int64     `json:"inserted"`
	Updated             int64     `json:"updated"`
	Skipped             int64     `json:"skipped"`
	LastError           string    `json:"last_error,omitempty"`
}

type RuleManifest struct {
	Version         string `json:"version"`
	Checksum        string `json:"checksum"`
	ContentChecksum string `json:"content_checksum,omitempty"`
	Count           int    `json:"count"`
}

type ReportMatch struct {
	RuleKey      string         `json:"rule_key,omitempty"`
	Group        string         `json:"group,omitempty"`
	Name         string         `json:"name,omitempty"`
	AssetID      int            `json:"asset_id,omitempty"`
	TaskID       int            `json:"task_id,omitempty"`
	Host         string         `json:"host,omitempty"`
	URL          string         `json:"url,omitempty"`
	IP           string         `json:"ip,omitempty"`
	Scope        string         `json:"scope,omitempty"`
	MatchedValue string         `json:"matched_value"`
	Context      map[string]any `json:"context,omitempty"`
	ObservedAt   time.Time      `json:"observed_at,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

type ReportResult struct {
	Inserted int `json:"inserted"`
	Updated  int `json:"updated"`
	Skipped  int `json:"skipped"`
	Total    int `json:"total"`
}

type PlatformClient struct {
	engine *Engine
	cfg    PlatformConfig
	http   *http.Client

	mu     sync.Mutex
	syncMu sync.Mutex
	status PlatformStatus
}

func PlatformConfigFromEnv() (PlatformConfig, error) {
	cfg := PlatformConfig{
		URL:          strings.TrimRight(strings.TrimSpace(os.Getenv("ASSETX_URL")), "/"),
		Token:        strings.TrimSpace(os.Getenv("ASSETX_TOKEN")),
		Source:       strings.ToLower(strings.TrimSpace(os.Getenv("ASSETX_SOURCE"))),
		RuleCache:    strings.TrimSpace(os.Getenv("ASSETX_RULE_CACHE")),
		SyncInterval: durationEnv("ASSETX_RULE_SYNC_INTERVAL", defaultSyncInterval),
		HTTPTimeout:  durationEnv("ASSETX_HTTP_TIMEOUT", defaultHTTPTimeout),
		MatchBatch:   intEnv("ASSETX_MATCH_BATCH", defaultMatchBatch, 1, 5000),
		IngestBatch:  intEnv("ASSETX_INGEST_BATCH", defaultIngestAssetsPerBatch, 1, maxIngestAssetsPerBatch),
	}
	if cfg.RuleCache == "" {
		if cache, err := os.UserCacheDir(); err == nil && cache != "" {
			cfg.RuleCache = filepath.Join(cache, "ghost", "assetx-hae-rules.yml")
		}
	}
	return cfg, cfg.Validate()
}

// Validate checks the URL/Token/Source triple. It is shared by the environment
// loader and by callers that merge in values from config.yaml's assetx section,
// so both configuration paths enforce the same contract.
func (cfg PlatformConfig) Validate() error {
	if cfg.Source != "" && !sourcePattern.MatchString(cfg.Source) {
		return errors.New("ASSETX_SOURCE (assetx.source) must match ^[a-zA-Z0-9._-]{1,64}$")
	}
	if cfg.URL == "" && cfg.Token == "" {
		return nil
	}
	if cfg.URL == "" || cfg.Token == "" {
		return errors.New("ASSETX_URL and ASSETX_TOKEN (assetx.url / assetx.token) must be configured together")
	}
	parsed, err := url.Parse(cfg.URL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.New("ASSETX_URL (assetx.url) must be an absolute http(s) URL")
	}
	return nil
}

func NewPlatformClient(engine *Engine, cfg PlatformConfig) (*PlatformClient, error) {
	if engine == nil {
		return nil, errors.New("nil HaE engine")
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = defaultSyncInterval
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultHTTPTimeout
	}
	if cfg.MatchBatch <= 0 || cfg.MatchBatch > 5000 {
		cfg.MatchBatch = defaultMatchBatch
	}
	if cfg.IngestBatch <= 0 || cfg.IngestBatch > maxIngestAssetsPerBatch {
		cfg.IngestBatch = defaultIngestAssetsPerBatch
	}
	client := &PlatformClient{
		engine: engine,
		cfg:    cfg,
		http: &http.Client{
			Timeout: cfg.HTTPTimeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	stats := engine.Stats()
	client.status = PlatformStatus{Enabled: cfg.URL != "" && cfg.Token != "", URL: cfg.URL,
		Source: cfg.Source, LoadedRules: stats.Loaded, SkippedRules: stats.Skipped,
		RuleChecksum: stats.Checksum, RuleContentChecksum: stats.Checksum,
		RuleVersion: stats.Version, RuleCount: stats.Loaded + stats.Skipped}
	if cfg.RuleCache != "" {
		if data, err := os.ReadFile(cfg.RuleCache); err == nil && len(data) > 0 {
			if loaded, loadErr := engine.Load(data, "cache"); loadErr == nil {
				client.status.LoadedRules = loaded.Loaded
				client.status.SkippedRules = loaded.Skipped
				client.status.RuleCount = loaded.Loaded + loaded.Skipped
				client.status.RuleChecksum = loaded.Checksum
				client.status.RuleContentChecksum = loaded.Checksum
				client.status.RuleVersion = loaded.Version
			}
		}
	}
	return client, nil
}

func NewPlatformClientFromEnv(engine *Engine) (*PlatformClient, error) {
	cfg, err := PlatformConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return NewPlatformClient(engine, cfg)
}

func (c *PlatformClient) Enabled() bool { return c != nil && c.cfg.URL != "" && c.cfg.Token != "" }

func (c *PlatformClient) SyncIfDue(ctx context.Context) error {
	if !c.Enabled() {
		return nil
	}
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	now := time.Now().UTC()
	c.mu.Lock()
	due := (c.status.NextSyncAttempt.IsZero() || !now.Before(c.status.NextSyncAttempt)) &&
		(c.status.LastSync.IsZero() || now.Sub(c.status.LastSync) >= c.cfg.SyncInterval)
	c.mu.Unlock()
	if !due {
		return nil
	}
	return c.sync(ctx, false, now)
}

func (c *PlatformClient) Sync(ctx context.Context, force bool) error {
	if !c.Enabled() {
		return nil
	}
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	return c.sync(ctx, force, time.Now().UTC())
}

func (c *PlatformClient) sync(ctx context.Context, force bool, attemptedAt time.Time) error {
	c.mu.Lock()
	c.status.LastSyncAttempt = attemptedAt
	c.mu.Unlock()
	var manifest RuleManifest
	if err := c.getJSON(ctx, "/api/v1/rules/manifest", &manifest); err != nil {
		c.recordSyncError(err, attemptedAt)
		return err
	}
	if manifest.Checksum == "" || manifest.Count < 0 {
		err := errors.New("AssetX returned an invalid rule manifest")
		c.recordSyncError(err, attemptedAt)
		return err
	}
	manifestChecksum, err := normalizeSHA256(manifest.Checksum)
	if err != nil {
		err = fmt.Errorf("invalid AssetX manifest checksum: %w", err)
		c.recordSyncError(err, attemptedAt)
		return err
	}
	contentChecksum := ""
	if strings.TrimSpace(manifest.ContentChecksum) != "" {
		contentChecksum, err = normalizeSHA256(manifest.ContentChecksum)
		if err != nil {
			err = fmt.Errorf("invalid AssetX content checksum: %w", err)
			c.recordSyncError(err, attemptedAt)
			return err
		}
	}
	c.mu.Lock()
	unchanged := !force && c.status.RuleChecksum == manifestChecksum && c.status.RuleVersion == manifest.Version &&
		(contentChecksum == "" || c.status.RuleContentChecksum == contentChecksum)
	c.mu.Unlock()
	if unchanged {
		c.recordSyncSuccess(time.Now().UTC())
		return nil
	}

	rules, err := c.getBytes(ctx, "/api/v1/rules/export?format=hae-yaml", MaxDocument)
	if err != nil {
		c.recordSyncError(err, attemptedAt)
		return err
	}
	staged := &Engine{}
	stats, err := staged.Load(rules, manifest.Version)
	if err != nil {
		c.recordSyncError(err, attemptedAt)
		return err
	}
	rawChecksum := checksumBytes(rules)
	if err := verifyRuleContentChecksum(manifestChecksum, contentChecksum, rawChecksum, rules); err != nil {
		c.recordSyncError(err, attemptedAt)
		return err
	}
	if c.cfg.RuleCache != "" {
		if err := atomicWrite(c.cfg.RuleCache, rules); err != nil {
			c.recordSyncError(err, attemptedAt)
			return err
		}
	}
	stats, err = c.engine.Load(rules, manifest.Version)
	if err != nil {
		c.recordSyncError(err, attemptedAt)
		return err
	}
	syncedAt := time.Now().UTC()
	c.mu.Lock()
	c.status.RuleChecksum = manifestChecksum
	c.status.RuleContentChecksum = rawChecksum
	c.status.RuleVersion = manifest.Version
	c.status.RuleCount = manifest.Count
	c.status.LoadedRules = stats.Loaded
	c.status.SkippedRules = stats.Skipped
	c.status.LastSync = syncedAt
	c.status.NextSyncAttempt = time.Time{}
	c.status.SyncFailures = 0
	c.status.LastError = ""
	c.mu.Unlock()
	return nil
}

func (c *PlatformClient) Report(ctx context.Context, matches []ReportMatch) (ReportResult, error) {
	result := ReportResult{Total: len(matches)}
	if !c.Enabled() || len(matches) == 0 {
		return result, nil
	}
	var pending []ReportMatch
	batchBytes := 0
	emptyBody := map[string]any{"matches": []ReportMatch{}}
	if c.cfg.Source != "" {
		emptyBody["source"] = c.cfg.Source
	}
	overhead, err := json.Marshal(emptyBody)
	if err != nil {
		return result, err
	}
	send := func() error {
		body := map[string]any{"matches": pending}
		if c.cfg.Source != "" {
			body["source"] = c.cfg.Source
		}
		var batch ReportResult
		if err := c.postJSONRetry(ctx, "/api/v1/rule-matches", body, &batch); err != nil {
			c.recordError(err)
			return err
		}
		result.Inserted += batch.Inserted
		result.Updated += batch.Updated
		result.Skipped += batch.Skipped
		pending, batchBytes = nil, 0
		return nil
	}
	for _, match := range matches {
		bounded, size, err := boundRuleReportJSON(match, maxRuleReportBatchBytes-len(overhead)-1)
		if err != nil {
			c.recordError(err)
			return result, err
		}
		if len(pending) > 0 && (len(pending) >= c.cfg.MatchBatch || len(overhead)+batchBytes+size+1 > maxRuleReportBatchBytes) {
			if err := send(); err != nil {
				return result, err
			}
		}
		pending = append(pending, bounded)
		batchBytes += size + 1
	}
	if len(pending) > 0 {
		if err := send(); err != nil {
			return result, err
		}
	}
	c.mu.Lock()
	c.status.LastReport = time.Now().UTC()
	c.status.Reported += int64(len(matches))
	c.status.Inserted += int64(result.Inserted)
	c.status.Updated += int64(result.Updated)
	c.status.Skipped += int64(result.Skipped)
	if c.status.SyncFailures == 0 {
		c.status.LastError = ""
	}
	c.mu.Unlock()
	return result, nil
}

func (c *PlatformClient) Status() PlatformStatus {
	if c == nil {
		return PlatformStatus{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

func (c *PlatformClient) getJSON(ctx context.Context, path string, output any) error {
	data, err := c.getBytes(ctx, path, maxResponseBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("decode AssetX response: %w", err)
	}
	return nil
}

func (c *PlatformClient) getBytes(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("AssetX request: %w", err)
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if readErr != nil {
		return nil, readErr
	}
	if int64(len(data)) > limit {
		return nil, errors.New("AssetX response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AssetX HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func (c *PlatformClient) postJSONRetry(ctx context.Context, path string, input, output any) error {
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			delay := time.Duration(200*(1<<(attempt-1))) * time.Millisecond
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL+path, bytes.NewReader(data))
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := c.http.Do(req)
		if doErr != nil {
			last = doErr
			continue
		}
		response, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		resp.Body.Close()
		if readErr != nil {
			last = readErr
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if output != nil && len(response) > 0 {
				if err := json.Unmarshal(response, output); err != nil {
					return err
				}
			}
			return nil
		}
		last = fmt.Errorf("AssetX HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(response)))
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return last
		}
	}
	return fmt.Errorf("AssetX report failed after retries: %w", last)
}

func (c *PlatformClient) recordError(err error) {
	if c == nil || err == nil {
		return
	}
	c.mu.Lock()
	c.status.LastError = err.Error()
	c.mu.Unlock()
}

func (c *PlatformClient) recordSyncError(err error, attemptedAt time.Time) {
	if c == nil || err == nil {
		return
	}
	c.mu.Lock()
	if c.status.LastSyncAttempt.IsZero() {
		c.status.LastSyncAttempt = attemptedAt
	}
	c.status.SyncFailures++
	c.status.NextSyncAttempt = time.Now().UTC().Add(syncFailureBackoff(c.status.SyncFailures))
	c.status.LastError = err.Error()
	c.mu.Unlock()
}

func (c *PlatformClient) recordSyncSuccess(syncedAt time.Time) {
	c.mu.Lock()
	c.status.LastSync = syncedAt
	c.status.NextSyncAttempt = time.Time{}
	c.status.SyncFailures = 0
	c.status.LastError = ""
	c.mu.Unlock()
}

func syncFailureBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	delay := syncBackoffBase
	for i := 1; i < failures && delay < syncBackoffMax; i++ {
		delay *= 2
		if delay >= syncBackoffMax {
			return syncBackoffMax
		}
	}
	return delay
}

func normalizeSHA256(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) >= len("sha256:") && strings.EqualFold(value[:len("sha256:")], "sha256:") {
		value = strings.TrimSpace(value[len("sha256:"):])
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return "", errors.New("must be a 64-character hexadecimal SHA-256 digest")
	}
	return strings.ToLower(value), nil
}

func checksumBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifyRuleContentChecksum(manifestChecksum, contentChecksum, rawChecksum string, rules []byte) error {
	if contentChecksum != "" {
		if contentChecksum != rawChecksum {
			return fmt.Errorf("AssetX rule export checksum mismatch: manifest content_checksum=%s export sha256=%s", contentChecksum, rawChecksum)
		}
		return nil
	}
	if manifestChecksum == rawChecksum {
		return nil
	}
	canonicalChecksum, err := canonicalDocumentChecksum(rules)
	if err != nil {
		return fmt.Errorf("canonicalize AssetX rule export: %w", err)
	}
	if manifestChecksum != canonicalChecksum {
		return fmt.Errorf("AssetX rule export checksum mismatch: manifest checksum=%s export sha256=%s", manifestChecksum, rawChecksum)
	}
	return nil
}

// canonicalDocumentChecksum supports AssetX releases that hashed the effective
// single-set JSON document instead of the exported YAML bytes.
func canonicalDocumentChecksum(data []byte) (string, error) {
	var document Document
	if err := yaml.Unmarshal(data, &document); err != nil {
		return "", err
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return "", err
	}
	return checksumBytes(bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))), nil
}

func atomicWrite(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err == nil {
		return nil
	} else if runtime.GOOS != "windows" {
		return err
	} else if info, statErr := os.Stat(path); statErr == nil && !info.Mode().IsRegular() {
		return err
	}

	// Windows does not consistently replace an existing destination with
	// os.Rename. Keep the previous complete cache available for rollback.
	backup := path + ".old"
	_ = os.Remove(backup)
	if err := os.Rename(path, backup); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(tempPath, path); err != nil {
			return err
		}
		return nil
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Rename(backup, path)
		return err
	}
	_ = os.Remove(backup)
	return nil
}

func durationEnv(name string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
		return duration
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return fallback
}

func intEnv(name string, fallback, minimum, maximum int) int {
	value, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil || value < minimum || value > maximum {
		return fallback
	}
	return value
}
