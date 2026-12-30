// Package wayback Wayback Machine (web.archive.org) CDX API 被动数据源。
// 完全被动，不向目标资产发任何流量。
package wayback

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/archivehttp"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/hquip/agent_ai/pkg/source/historicalurl"
	"github.com/imroc/req/v3"
)

const defaultCDXURL = "https://web.archive.org/cdx/search/cdx"

// Wayback 数据源
type Wayback struct {
	*source.BaseSource
	client               *req.Client
	highValueOnly        bool
	includeBusinessPaths bool
	endpoint             string
	historyClient        *archivehttp.Client
	continuationPages    int
	continuationDir      string
	continuationKind     string
}

// New 创建 Wayback 数据源
func New() *Wayback {
	return &Wayback{
		BaseSource:           source.NewBaseSource("wayback"),
		client:               source.NewClient().SetTimeout(60 * time.Second).SetUserAgent("Mozilla/5.0 (compatible; PassiveRecon/1.0)"),
		highValueOnly:        true,
		includeBusinessPaths: true,
		endpoint:             defaultCDXURL,
		historyClient:        archivehttp.New(),
	}
}

// Accepts 接受的输入类型
func (w *Wayback) Accepts() []string { return []string{"domain"} }

// NeedsKey 是否需要 API Key
func (w *Wayback) NeedsKey() bool { return false }

// SetConfig 设置配置
func (w *Wayback) SetConfig(cfg map[string]any) error {
	_ = w.BaseSource.SetConfig(cfg)
	if v, ok := cfg["continuation_pages"].(int); ok && v > 0 {
		w.continuationPages = v
	}
	if v, ok := cfg["continuation_dir"].(string); ok {
		w.continuationDir = v
	}
	if v, ok := cfg["continuation_kind"].(string); ok {
		w.continuationKind = v
	}
	w.historyClient.Configure(cfg)
	if raw, ok := cfg["cdx_endpoint"].(string); ok && raw != "" {
		if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") {
			w.endpoint = raw
		}
	}
	if v, ok := cfg["proxy"].(string); ok && v != "" {
		w.client.SetProxyURL(v)
	}
	if v, ok := cfg["timeout"].(int); ok && v > 0 {
		w.client.SetTimeout(time.Duration(v) * time.Second)
	}
	if v, ok := cfg["high_value_only"].(bool); ok {
		w.highValueOnly = v
	}
	if v, ok := cfg["include_business_paths"].(bool); ok {
		w.includeBusinessPaths = v
	}
	return nil
}

// Search 执行搜索
func (w *Wayback) Search(ctx context.Context, target string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	domain := strings.TrimSpace(target)
	if domain == "" {
		return nil, nil
	}
	limit := cfg.MaxAssets
	continuationPath := ""
	continuationStart := ""
	if limit == 0 {
		continuationPath = w.continuationPath(domain)
		if continuationPath != "" {
			state, err := readContinuation(continuationPath)
			if err != nil {
				return nil, err
			}
			if state.Pending != "" {
				return loadPendingContinuation(continuationPath, state)
			}
			state.Target = domain
			state.Provider = w.continuationKind
			if state.Provider == "" {
				state.Provider = "wayback"
			}
			if err = writeContinuation(continuationPath, state); err != nil {
				return nil, err
			}
			if !state.Complete {
				continuationStart = state.Next
			}
		}
	}

	endpoint := strings.TrimSpace(w.endpoint)
	if endpoint == "" {
		endpoint = defaultCDXURL
	}
	u, _ := url.Parse(endpoint)
	q := u.Query()
	q.Set("url", domain)
	q.Set("output", "json")
	q.Set("fl", "original,timestamp,mimetype,statuscode,digest")
	// Deduplicate by URL and digest locally: digest-only edge collapsing can
	// hide different business paths that return the same content.
	q.Set("showResumeKey", "true")
	q.Set("matchType", "domain")
	q.Set("limit", "1000") // Page size, never a total-result limit.
	if continuationStart != "" {
		q.Set("resumeKey", continuationStart)
	}

	type scoredAsset struct {
		asset *models.Asset
		score int
		ts    string
	}
	unique := map[string]scoredAsset{}
	subdomains := make([]*models.Asset, 0)
	seenSubs := map[string]bool{}
	rootDomain := strings.TrimPrefix(strings.ToLower(domain), "*.")
	resumeKeys := map[string]bool{}
	var searchErr error
	pages := 0
	continuationNext := ""
	for {
		u.RawQuery = q.Encode()
		resp, err := w.historyClient.Get(ctx, u.String(), nil, func(r *archivehttp.Response) error { _, _, err := parseCDXPage(string(r.Body)); return err })
		if err != nil {
			searchErr = fmt.Errorf("wayback request: %w", err)
			break
		}
		rows, next, err := parseCDXPage(string(resp.Body))
		if err != nil {
			searchErr = err
			break
		}
		pages++
		for _, row := range rows {
			urlStr, ts, mime, sc, digest := row["original"], row["timestamp"], row["mimetype"], row["statuscode"], row["digest"]
			statusCode, _ := strconv.Atoi(sc)
			candidate := historicalurl.Candidate{URL: urlStr, MIMEType: mime, StatusCode: statusCode, Timestamp: ts, Digest: digest}
			decision := historicalurl.Classify(candidate)
			businessPath := w.includeBusinessPaths && retainBusinessPath(candidate, decision)
			if businessPath && !decision.Keep && decision.Category == historicalurl.CategoryNoise {
				decision.Category = historicalurl.Category("business_path")
				decision.Categories = []historicalurl.Category{decision.Category}
			}
			a, host := newArchiveAssetWithDecision(urlStr, ts, mime, sc, digest, decision)
			if a == nil {
				continue
			}
			if decision.Keep || businessPath || !w.highValueOnly {
				if businessPath && !decision.Keep {
					a.WithTags("historical-path").WithRaw("historical_retention", "business_path_inventory")
				}
				key := decision.CanonicalURL + "\x00" + strings.ToLower(strings.TrimSpace(digest))
				if digest == "" || digest == "-" {
					key += "\x00" + ts
				}
				if previous, exists := unique[key]; !exists || ts > previous.ts {
					unique[key] = scoredAsset{asset: a, score: decision.Score, ts: ts}
				}
			}
			if !seenSubs[host] && (host == rootDomain || strings.HasSuffix(host, "."+rootDomain)) {
				seenSubs[host] = true
				sub := models.NewAsset().WithDomain(host).WithHost(host).WithSource("wayback").WithUpdateTime(fmtTS(ts))
				sub.WithRaw("first_seen_ts", ts)
				sub.Normalize()
				subdomains = append(subdomains, sub)
			}
		}
		if next == "" || limit > 0 && len(unique) >= limit {
			break
		}
		if continuationPath != "" && pages >= w.continuationPages && len(unique)+len(subdomains) > 0 {
			continuationNext = next
			break
		}
		if resumeKeys[next] {
			searchErr = fmt.Errorf("wayback returned a repeated resume key")
			break
		}
		resumeKeys[next] = true
		q.Set("resumeKey", next)
	}
	important := make([]scoredAsset, 0, len(unique))
	for _, item := range unique {
		important = append(important, item)
	}
	sort.SliceStable(important, func(i, j int) bool {
		if important[i].score != important[j].score {
			return important[i].score > important[j].score
		}
		if important[i].ts != important[j].ts {
			return important[i].ts > important[j].ts
		}
		if important[i].asset.URL != important[j].asset.URL {
			return important[i].asset.URL < important[j].asset.URL
		}
		return important[i].asset.Raw["digest"] < important[j].asset.Raw["digest"]
	})
	out := make([]*models.Asset, 0, len(important)+len(subdomains))
	for _, item := range important {
		if limit > 0 && len(out) >= limit {
			break
		}
		out = append(out, item.asset)
	}
	for _, sub := range subdomains {
		if limit > 0 && len(out) >= limit {
			break
		}
		out = append(out, sub)
	}
	if continuationPath != "" && searchErr == nil && len(out) > 0 {
		return savePendingContinuation(continuationPath, out, continuationNext)
	}
	if continuationPath != "" && searchErr == nil && len(out) == 0 {
		state, err := readContinuation(continuationPath)
		if err != nil {
			return nil, err
		}
		state.Complete = true
		state.Next = ""
		if err = writeContinuation(continuationPath, state); err != nil {
			return nil, err
		}
	}
	return out, searchErr
}

// Keep ordinary business paths as inventory without promoting them to
// high-value snapshot downloads or retaining known static/tracking noise.
func retainBusinessPath(candidate historicalurl.Candidate, decision historicalurl.Decision) bool {
	for _, reason := range decision.Reasons {
		switch reason {
		case historicalurl.ReasonInvalidURL, historicalurl.ReasonImageResource,
			historicalurl.ReasonStylesheetResource, historicalurl.ReasonFontResource,
			historicalurl.ReasonMediaResource, historicalurl.ReasonBinaryResource,
			historicalurl.ReasonAdvertisingOrAnalytics, historicalurl.ReasonPublicLibrary:
			return false
		}
	}
	parsed, err := url.Parse(candidate.URL)
	return err == nil && parsed.Hostname() != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Path != "" && parsed.Path != "/"
}

func parseCDXPage(body string) ([]map[string]string, string, error) {
	decoder := json.NewDecoder(strings.NewReader(body))
	var page [][]string
	if err := decoder.Decode(&page); err != nil {
		return nil, "", fmt.Errorf("wayback invalid CDX response: %w", err)
	}
	var records []map[string]string
	next := ""
	if len(page) > 0 {
		original := false
		for _, field := range page[0] {
			original = original || field == "original"
		}
		if !original {
			return nil, "", fmt.Errorf("wayback CDX header has no original URL field")
		}
		for _, values := range page[1:] {
			if len(values) == 0 {
				continue
			}
			if len(values) == 1 {
				next = strings.TrimSpace(values[0])
				continue
			}
			row := map[string]string{}
			for index, field := range page[0] {
				if index < len(values) {
					row[field] = values[index]
				}
			}
			records = append(records, row)
		}
	}
	var tail []string
	if err := decoder.Decode(&tail); err == nil && len(tail) == 1 {
		next = strings.TrimSpace(tail[0])
	} else if err != io.EOF {
		return nil, "", fmt.Errorf("wayback invalid CDX resume key")
	}
	return records, next, nil
}

func newArchiveAsset(urlStr, ts, mime, statusCode string) (*models.Asset, string) {
	status, _ := strconv.Atoi(statusCode)
	decision := historicalurl.Classify(historicalurl.Candidate{
		URL: urlStr, MIMEType: mime, StatusCode: status, Timestamp: ts,
	})
	return newArchiveAssetWithDecision(urlStr, ts, mime, statusCode, "", decision)
}

func newArchiveAssetWithDecision(urlStr, ts, mime, statusCode, digest string, decision historicalurl.Decision) (*models.Asset, string) {
	title := ""
	if statusCode != "" || mime != "" {
		title = fmt.Sprintf("[%s] %s", statusCode, mime)
	}
	archivedAt := archiveTime(ts)
	if archivedAt == "" {
		archivedAt = fmtTS(ts)
	}
	a := models.NewAsset().
		WithURL(urlStr).
		WithTitle(title).
		WithUpdateTime(archivedAt).
		WithSource("wayback")
	a.PopulateURLIdentity()
	if a.Host == "" {
		return nil, ""
	}
	// Keep URL as the smart-dedup identity even though Host is populated for
	// display/export; otherwise all archived paths on one host collapse.
	a.WithRaw("dedup_key", archivehttp.Identity("wayback", urlStr, digest, ts)).
		WithRaw("host", a.Host).
		WithRaw("timestamp", ts).
		WithRaw("mimetype", mime).
		WithRaw("statuscode", statusCode).
		WithRaw("digest", digest).
		WithRaw("archived_at", archivedAt).
		WithRaw("snapshot", "https://web.archive.org/web/"+ts+"/"+urlStr).
		WithRaw("snapshot_raw_url", rawSnapshotURL(urlStr, ts)).
		WithRaw("historical_canonical_url", decision.CanonicalURL).
		WithRaw("historical_category", string(decision.Category)).
		WithRaw("historical_score", strconv.Itoa(decision.Score)).
		WithRaw("historical_reasons", historicalReasons(decision.Reasons)).
		WithRaw("historical_categories", historicalCategories(decision.Categories)).
		WithRaw("historical_parameters", strings.Join(decision.MeaningfulParameters, ","))
	a.WithTags("historical", "wayback")
	if decision.Keep {
		a.WithTags("high-value", "history:"+string(decision.Category))
	}
	if tags := core.Classify(urlStr); len(tags) > 0 {
		a.WithTags(tags...)
	}
	a.Normalize()
	return a, a.Host
}

func rawSnapshotURL(original, ts string) string {
	if strings.TrimSpace(original) == "" || len(ts) != 14 {
		return ""
	}
	if _, err := time.Parse("20060102150405", ts); err != nil {
		return ""
	}
	return "https://web.archive.org/web/" + ts + "id_/" + original
}

func archiveTime(ts string) string {
	parsed, err := time.ParseInLocation("20060102150405", ts, time.UTC)
	if err != nil {
		return ""
	}
	return parsed.UTC().Format(time.RFC3339)
}

func historicalReasons(values []historicalurl.Reason) string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, string(value))
	}
	return strings.Join(out, ",")
}

func historicalCategories(values []historicalurl.Category) string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, string(value))
	}
	return strings.Join(out, ",")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// fmtTS 把 yyyymmddhhmmss 格式化为可读字符串
func fmtTS(ts string) string {
	if len(ts) < 8 {
		return ts
	}
	get := func(s, e int) string {
		if e > len(ts) {
			return "00"
		}
		return ts[s:e]
	}
	return fmt.Sprintf("%s-%s-%s %s:%s:%s",
		get(0, 4), get(4, 6), get(6, 8),
		get(8, 10), get(10, 12), get(12, 14))
}
