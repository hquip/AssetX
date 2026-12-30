package jscrawl

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/hae"
)

// HistoricalSnapshot separates the original URL used for route resolution
// and project scope from the archive URL used for network retrieval.
type HistoricalSnapshot struct {
	Provider    string `json:"provider,omitempty"`
	Transport   string `json:"transport,omitempty"`
	Offset      int64  `json:"offset,omitempty"`
	Length      int64  `json:"length,omitempty"`
	URL         string `json:"url"`
	SnapshotURL string `json:"snapshot_url"`
	Timestamp   string `json:"timestamp,omitempty"`
	ArchivedAt  string `json:"archived_at,omitempty"`
	MIMEType    string `json:"mime_type,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	Digest      string `json:"digest,omitempty"`
	Category    string `json:"category,omitempty"`
	Score       int    `json:"score,omitempty"`
}

// CrawlHistorical fetches public archive snapshots while retaining original
// URLs in every Page, JavaScriptFile and Route. It never follows references
// discovered inside archived content, so archive rewriting cannot expand the
// network request set or escape the supplied snapshot list.
func CrawlHistorical(ctx context.Context, cfg Config, snapshots []HistoricalSnapshot) *Result {
	cfg.Normalize()
	started := time.Now()
	result := &Result{}
	if len(snapshots) == 0 {
		return result
	}
	crawler := newCrawler(&cfg)
	fetchCfg := cfg
	// The project policy governs the logical original URL; archive retrieval
	// uses the provider transport's own URL validation and redirect policy.
	fetchCfg.AllowURL = nil
	fetchCfg.Seeds = nil
	fetchCfg.SameHostOnly = false
	fetchCfg.AllowExternalJS = false
	fetchCfg.Headers = nil
	fetchCfg.Cookie = ""
	fetchCfg.FollowRedirects = true
	fetchClient := buildClient(&fetchCfg)

	unique := make([]HistoricalSnapshot, 0, len(snapshots))
	seen := map[string]struct{}{}
	for _, snapshot := range snapshots {
		snapshot.URL = strings.TrimSpace(snapshot.URL)
		snapshot.SnapshotURL = strings.TrimSpace(snapshot.SnapshotURL)
		if snapshot.URL == "" || snapshot.SnapshotURL == "" {
			continue
		}
		if cfg.AllowURL != nil && !cfg.AllowURL(snapshot.URL) {
			continue
		}
		key := historicalSnapshotKey(crawler, snapshot.URL, snapshot.Digest, snapshot.SnapshotURL)
		if _, exists := seen[key]; exists || crawler.fetched[key] {
			continue
		}
		if cfg.MaxPages > 0 && len(unique)+len(crawler.pages) >= cfg.MaxPages {
			break
		}
		seen[key] = struct{}{}
		crawler.fetched[key] = true
		unique = append(unique, snapshot)
		result.Seeds = append(result.Seeds, snapshot.URL)
	}
	crawler.count.Store(int32(len(crawler.fetched)))
	crawler.progressScheduled = len(crawler.fetched)
	crawler.emitProgress("", int(crawler.completed.Load()), len(crawler.fetched))

	var group sync.WaitGroup
	work := make(chan HistoricalSnapshot)
	for i := 0; i < cfg.Concurrency; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for snapshot := range work {
				if ctx.Err() != nil {
					crawler.commitPage(&pageOutcome{page: historicalErrorPage(snapshot, ctx.Err())})
					continue
				}
				crawler.commitPage(fetchHistoricalSnapshot(ctx, crawler, fetchClient, &fetchCfg, snapshot))
			}
		}()
	}
	for _, snapshot := range unique {
		work <- snapshot
	}
	close(work)
	group.Wait()

	sort.Slice(crawler.pages, func(i, j int) bool {
		if crawler.pages[i].URL != crawler.pages[j].URL {
			return crawler.pages[i].URL < crawler.pages[j].URL
		}
		if crawler.pages[i].ArchivedAt != crawler.pages[j].ArchivedAt {
			return crawler.pages[i].ArchivedAt < crawler.pages[j].ArchivedAt
		}
		return crawler.pages[i].ArchiveDigest < crawler.pages[j].ArchiveDigest
	})
	sort.Slice(crawler.inlineScripts, func(i, j int) bool {
		if crawler.inlineScripts[i].PageURL != crawler.inlineScripts[j].PageURL {
			return crawler.inlineScripts[i].PageURL < crawler.inlineScripts[j].PageURL
		}
		return crawler.inlineScripts[i].Index < crawler.inlineScripts[j].Index
	})
	result.Pages = crawler.pages
	result.InlineScripts = crawler.inlineScripts
	result.Forms = crawler.forms
	result.SourceMaps = crawler.sourceMaps
	result.Parameters = sortedKeys(crawler.paramSet)
	result.WebSockets = sortedKeys(crawler.wsSet)
	result.Endpoints, result.Secrets, result.Stats = aggregate(crawler.pages, crawler.smMatches)
	result.Stats.FormsFound = len(crawler.forms)
	result.Stats.ParamsFound = len(result.Parameters)
	result.Stats.WebSocketsFound = len(result.WebSockets)
	result.Stats.SourceMapsFetched = len(crawler.sourceMaps)
	result.Stats.InlineScriptsFound = len(crawler.inlineScripts)
	finalizeIntelligence(result)
	result.DurationMS = time.Since(started).Milliseconds()
	return result
}

func historicalSnapshotKey(crawler *crawler, logicalURL, digest, snapshotURL string) string {
	key := crawler.dedupKey(logicalURL)
	if digest = strings.ToLower(strings.TrimSpace(digest)); digest != "" {
		return key + "\x00digest:" + digest
	}
	if snapshotURL = strings.TrimSpace(snapshotURL); snapshotURL != "" {
		return key + "\x00snapshot:" + snapshotURL
	}
	return key
}

func historicalErrorPage(snapshot HistoricalSnapshot, err error) *Page {
	message := ""
	if err != nil {
		message = err.Error()
	}
	provider := snapshot.Provider
	if provider == "" {
		provider = "wayback"
	}
	return &Page{
		URL: snapshot.URL, Source: provider, Err: message, Historical: true,
		SnapshotURL: snapshot.SnapshotURL, ArchivedAt: snapshot.ArchivedAt, ArchiveDigest: snapshot.Digest,
	}
}

func fetchHistoricalSnapshot(ctx context.Context, crawler *crawler, client *http.Client, fetchCfg *Config, snapshot HistoricalSnapshot) *pageOutcome {
	started := time.Now()
	page := historicalErrorPage(snapshot, nil)
	outcome := &pageOutcome{page: page, parameters: collectParams(snapshot.URL)}
	var body []byte
	var archiveStatus int
	var archiveType string
	var err error
	if snapshot.Provider != "" {
		body, archiveStatus, archiveType, err = fetchArchive(ctx, fetchCfg, snapshot)
	} else {
		body, archiveStatus, archiveType, err = do(ctx, client, snapshot.SnapshotURL, fetchCfg, crawler.rateLimit)
	}
	if err != nil {
		setArchiveFetchError(page, archiveStatus, err)
		page.DurationMS = time.Since(started).Milliseconds()
		return outcome
	}
	// A WARC was successfully downloaded at this point. Its embedded HTTP
	// status belongs to the original site and is valid historical evidence.
	if snapshot.Transport != "warc" && (archiveStatus < 200 || archiveStatus >= 300) {
		setArchiveFetchError(page, archiveStatus, fmt.Errorf("archive snapshot HTTP status %d", archiveStatus))
		page.DurationMS = time.Since(started).Milliseconds()
		return outcome
	}
	page.Status = snapshot.StatusCode
	page.ArchiveFetchStatus = archiveStatus
	if snapshot.Transport == "warc" {
		page.Status = archiveStatus
		page.ArchiveFetchStatus = http.StatusPartialContent
	}
	if page.Status < 100 || page.Status > 599 {
		page.Status = archiveStatus
	}
	page.ContentType = strings.TrimSpace(snapshot.MIMEType)
	if page.ContentType == "" {
		page.ContentType = archiveType
	}
	page.BodyLen = len(body)
	page.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256(body))
	analyzeHistoricalBody(crawler, outcome, body)
	page.DurationMS = time.Since(started).Milliseconds()
	return outcome
}

func analyzeHistoricalBody(crawler *crawler, outcome *pageOutcome, body []byte) {
	page := outcome.page
	text := string(body)
	page.Matches = scanBody(text)
	page.Matches = append(page.Matches, extractGraphQLOperations(text)...)
	if crawler.cfg.HaE != nil {
		reqLine, reqHeader := haeRequest(page.URL, crawler.cfg)
		page.HaEMatches = crawler.cfg.HaE.Apply(hae.Message{
			RequestLine: reqLine, RequestHeader: reqHeader,
			ResponseLine:   "HTTP/1.1 " + strconv.Itoa(page.Status),
			ResponseHeader: "Content-Type: " + page.ContentType,
			ResponseBody:   text,
		})
	}
	page.References = extractReferences(page.URL, text, page.ContentType)
	for _, match := range wsURLPattern.FindAllStringSubmatch(text, -1) {
		if len(match) < 2 {
			continue
		}
		outcome.webSockets = appendUniqueString(outcome.webSockets, match[1])
		page.Matches = appendUniqueMatch(page.Matches, &Match{Type: "endpoint", Rule: "websocket_url", Value: match[1], Severity: "info"})
	}
	contentType := strings.ToLower(page.ContentType)
	isHTML := strings.Contains(contentType, "html") || looksLikeHTMLDocument(text)
	if isHTML {
		outcome.inlineScripts = crawler.scanInlineScripts(page, text)
		if crawler.cfg.ExtractForms {
			outcome.forms = extractForms(page.URL, text)
			for _, form := range outcome.forms {
				for _, input := range form.Inputs {
					outcome.parameters = appendUniqueString(outcome.parameters, input.Name)
				}
			}
		}
	}
	crawler.inspectPageDiscovery(page, text, isJavaScriptPage(page), isHTML)
	if sourceMap, matches := parseHistoricalSourceMap(page.URL, body, crawler.cfg.UseAST, enabled(crawler.cfg.DiscoverApplications)); sourceMap != nil {
		crawler.classifyDiscoveries(sourceMap.Discoveries)
		for _, item := range sourceMap.Discoveries {
			page.Discoveries = appendDiscovery(page.Discoveries, item)
		}
		outcome.sourceMaps = append(outcome.sourceMaps, sourceMap)
		outcome.sourceMapMatches = append(outcome.sourceMapMatches, matches...)
		for _, match := range matches {
			page.Matches = appendUniqueMatch(page.Matches, match)
		}
	}
}

func parseHistoricalSourceMap(logicalURL string, body []byte, useAST bool, discover ...bool) (*SourceMapInfo, []*Match) {
	if !strings.HasSuffix(strings.ToLower(strings.SplitN(logicalURL, "?", 2)[0]), ".map") {
		return nil, nil
	}
	var document sourceMapV3
	if err := json.Unmarshal(stripBOM(body), &document); err != nil || document.Version == 0 {
		return nil, nil
	}
	info := &SourceMapInfo{URL: logicalURL, Version: document.Version, File: document.File, Sources: document.Sources}
	matches := make([]*Match, 0)
	for index, content := range document.SourcesContent {
		if content == "" {
			continue
		}
		info.HasContent = true
		info.BytesRecovered += len(content)
		entryMatches := scanBody(content)
		entryMatches = append(entryMatches, extractGraphQLOperations(content)...)
		astMatches, discoveries := sourceMapDiscovery(info, index, content, useAST, len(discover) > 0 && discover[0])
		entryMatches = append(entryMatches, astMatches...)
		for _, item := range discoveries {
			info.Discoveries = appendDiscovery(info.Discoveries, item)
		}
		for _, match := range entryMatches {
			matches = appendUniqueMatch(matches, match)
		}
	}
	info.SecretsInContent = countByType(matches, "secret")
	return info, matches
}
