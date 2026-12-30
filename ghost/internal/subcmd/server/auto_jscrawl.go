package server

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/active/webcandidate"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source/historicalurl"
)

const autoProjectJSTrigger = "auto_httpx"
const autoHistoricalJSTrigger = "auto_wayback"
const maxHistoricalVersionsPerURL = 3

type projectAutoJSSubmission struct {
	run      core.ProjectJSRun
	prepared preparedJSIntelRun
	created  bool
}

type projectAutoJSPolicy struct {
	webScope *projectWebScope
	roots    []string
	excludes []string
	patterns []string
}

func loadProjectAutoJSPolicy(projectID int) (core.Project, projectAutoJSPolicy, error) {
	project, err := core.GetProject(projectID)
	if err != nil {
		return core.Project{}, projectAutoJSPolicy{}, err
	}
	scopes, err := core.ListProjectScopes(projectID)
	if err != nil {
		return core.Project{}, projectAutoJSPolicy{}, err
	}
	policy := projectAutoJSPolicy{}
	policy.webScope = readProjectWebScope(scopes)
	rootSeen := map[string]struct{}{}
	for _, scope := range scopes {
		switch scope.ScopeType {
		case "root_domain":
			root := normalizeAutoJSDomain(scope.Value)
			if root == "" {
				continue
			}
			if _, exists := rootSeen[root]; !exists {
				rootSeen[root] = struct{}{}
				policy.roots = append(policy.roots, root)
			}
		case "exclude":
			value := strings.TrimSpace(scope.Value)
			if value == "" {
				continue
			}
			policy.excludes = append(policy.excludes, value)
			if pattern := projectExcludePattern(value); pattern != "" {
				policy.patterns = append(policy.patterns, pattern)
			}
		}
	}
	sort.Strings(policy.roots)
	sort.Strings(policy.patterns)
	return project, policy, nil
}

func normalizeAutoJSDomain(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	raw = strings.TrimPrefix(raw, "*.")
	if strings.Contains(raw, "://") {
		if parsed, err := url.Parse(raw); err == nil {
			raw = parsed.Hostname()
		}
	} else if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	} else if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		raw = raw[:slash]
	}
	return strings.Trim(strings.TrimSpace(raw), ".[]")
}

func projectExcludePattern(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "re:") {
		pattern := strings.TrimSpace(value[3:])
		if pattern == "" {
			return ""
		}
		if _, err := regexp.Compile(pattern); err == nil {
			return pattern
		}
		return ""
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" && parsed.Hostname() != "" {
		parsed.User = nil
		parsed.Fragment = ""
		return `(?i)^` + regexp.QuoteMeta(parsed.String())
	}
	if strings.HasPrefix(value, "/") {
		return regexp.QuoteMeta(value)
	}
	if domain := normalizeAutoJSDomain(value); strings.Contains(domain, ".") || net.ParseIP(domain) != nil {
		return `(?i)^https?://(?:[^./:]+\.)*` + regexp.QuoteMeta(domain) + `(?::\d+)?(?:/|$)`
	}
	return regexp.QuoteMeta(value)
}

func (policy projectAutoJSPolicy) excluded(raw string) bool {
	if policy.webScope != nil && !policy.webScope.allowed(raw) {
		return true
	}
	parsed, _ := url.Parse(raw)
	host := ""
	path := ""
	if parsed != nil {
		host = strings.ToLower(parsed.Hostname())
		path = parsed.EscapedPath()
		if path == "" {
			path = "/"
		}
	}
	for _, excluded := range policy.excludes {
		value := strings.TrimSpace(excluded)
		if strings.HasPrefix(strings.ToLower(value), "re:") {
			if pattern, err := regexp.Compile(strings.TrimSpace(value[3:])); err == nil && pattern.MatchString(raw) {
				return true
			}
			continue
		}
		if strings.HasPrefix(value, "/") && strings.HasPrefix(path, value) {
			return true
		}
		if excludedURL, err := url.Parse(value); err == nil && excludedURL.Scheme != "" && excludedURL.Hostname() != "" {
			candidate := canonicalAutoJSURL(value)
			boundary := strings.TrimSuffix(candidate, "/") + "/"
			if candidate != "" && (raw == candidate || strings.HasPrefix(raw, boundary)) {
				return true
			}
			continue
		}
		domain := normalizeAutoJSDomain(value)
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			return true
		}
	}
	return false
}

func hostWithinAutoJSScope(host string, roots []string) bool {
	host = normalizeAutoJSDomain(host)
	if host == "" {
		return false
	}
	for _, root := range roots {
		if host == root || strings.HasSuffix(host, "."+root) {
			return true
		}
	}
	return false
}

func sameAutoJSOriginScope(sourceHost, finalHost string) bool {
	sourceHost = normalizeAutoJSDomain(sourceHost)
	finalHost = normalizeAutoJSDomain(finalHost)
	if sourceHost == "" || finalHost == "" {
		return false
	}
	if sourceHost == finalHost {
		return true
	}
	if net.ParseIP(sourceHost) != nil || net.ParseIP(finalHost) != nil {
		return false
	}
	left, right := core.RootDomain(sourceHost), core.RootDomain(finalHost)
	return left != "" && left == right
}

// canonicalAutoJSURL removes fragments, credentials, cache-busting queries
// and default ports before a URL is persisted as an automatic crawl seed.
func canonicalAutoJSURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	parsed.Host = host
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed.String()
}

func autoJSCandidateFromAsset(asset *models.Asset) bool {
	if asset == nil || !strings.EqualFold(strings.TrimSpace(asset.Source), "httpx") || asset.Raw == nil {
		return false
	}
	status, _ := strconv.Atoi(strings.TrimSpace(asset.Raw["status"]))
	bodyLength, _ := strconv.ParseInt(strings.TrimSpace(asset.Raw["content_length"]), 10, 64)
	classification := webcandidate.Classify(webcandidate.Observation{
		URL: asset.URL, StatusCode: status, ContentType: asset.Raw["content_type"],
		BodyLength: bodyLength, TransportError: asset.Raw["err"],
	})
	if explicit, exists := asset.Raw["js_candidate"]; exists {
		return classification.Alive && strings.EqualFold(strings.TrimSpace(explicit), "true")
	}
	return classification.JSCandidate
}

func projectAutoJSSeedsFromAssets(assets []*models.Asset, policy projectAutoJSPolicy, maxSeeds int) []string {
	seen := map[string]struct{}{}
	seeds := make([]string, 0)
	for _, asset := range assets {
		if !autoJSCandidateFromAsset(asset) {
			continue
		}
		seed := canonicalAutoJSURL(asset.URL)
		if seed == "" || policy.excluded(seed) {
			continue
		}
		parsed, _ := url.Parse(seed)
		finalHost := parsed.Hostname()
		if len(policy.roots) > 0 {
			if !hostWithinAutoJSScope(finalHost, policy.roots) {
				continue
			}
		} else if !sameAutoJSOriginScope(asset.Host, finalHost) {
			continue
		}
		if _, exists := seen[seed]; exists {
			continue
		}
		seen[seed] = struct{}{}
		seeds = append(seeds, seed)
	}
	sort.Strings(seeds)
	if maxSeeds > 0 && len(seeds) > maxSeeds {
		seeds = seeds[:maxSeeds]
	}
	return seeds
}

func isWaybackSource(source string) bool {
	for _, name := range strings.Split(strings.ToLower(source), "+") {
		if strings.TrimSpace(name) == "wayback" {
			return true
		}
	}
	return false
}

func validWaybackRawSnapshot(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Hostname(), "web.archive.org") ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") {
		return ""
	}
	if matched, _ := regexp.MatchString(`^/web/\d{14}id_/https?://`, parsed.EscapedPath()); !matched {
		return ""
	}
	parsed.User = nil
	parsed.Fragment = ""
	return parsed.String()
}

func historicalCategoryFetchable(category string) bool {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case string(historicalurl.CategoryJavaScript), string(historicalurl.CategorySourceMap), string(historicalurl.CategoryManifest):
		return true
	default:
		return false
	}
}

func projectHistoricalSnapshotsFromAssets(assets []*models.Asset, policy projectAutoJSPolicy, maxSnapshots int) []jscrawl.HistoricalSnapshot {
	type scored struct {
		snapshot jscrawl.HistoricalSnapshot
		score    int
	}
	items := make([]scored, 0)
	seen := map[string]struct{}{}
	for _, asset := range assets {
		if asset == nil || asset.Raw == nil {
			continue
		}
		logical := strings.TrimSpace(asset.Raw["historical_canonical_url"])
		if logical == "" {
			logical = strings.TrimSpace(asset.URL)
		}
		parsed, err := url.Parse(logical)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || policy.excluded(logical) {
			continue
		}
		if len(policy.roots) > 0 && !hostWithinAutoJSScope(parsed.Hostname(), policy.roots) {
			continue
		}
		category := strings.TrimSpace(asset.Raw["historical_category"])
		if category == "" {
			status, _ := strconv.Atoi(asset.Raw["statuscode"])
			decision := historicalurl.Classify(historicalurl.Candidate{
				URL: logical, MIMEType: asset.Raw["mimetype"], StatusCode: status,
				Timestamp: asset.Raw["timestamp"], Digest: asset.Raw["digest"],
			})
			category = string(decision.Category)
			if !decision.Keep {
				continue
			}
		}
		if !historicalCategoryFetchable(category) && !strings.Contains(strings.ToLower(asset.Raw["mimetype"]), "html") {
			continue
		}
		location, usable := historicalLocation(asset)
		if !usable {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(asset.Raw["digest"]))
		key := logical
		if digest != "" {
			key += "\x00" + digest
		} else {
			key += "\x00" + asset.Raw["timestamp"] + "\x00" + location.SnapshotURL
		}
		key += "\x00" + location.Provider
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		status, _ := strconv.Atoi(asset.Raw["statuscode"])
		score, _ := strconv.Atoi(asset.Raw["historical_score"])
		items = append(items, scored{snapshot: jscrawl.HistoricalSnapshot{
			Provider: location.Provider, Transport: location.Transport, Offset: location.Offset, Length: location.Length,
			URL: logical, SnapshotURL: location.SnapshotURL, Timestamp: asset.Raw["timestamp"],
			ArchivedAt: asset.Raw["archived_at"], MIMEType: asset.Raw["mimetype"],
			StatusCode: status, Digest: asset.Raw["digest"], Category: category, Score: score,
		}, score: score})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		if items[i].snapshot.ArchivedAt != items[j].snapshot.ArchivedAt {
			return items[i].snapshot.ArchivedAt > items[j].snapshot.ArchivedAt
		}
		return items[i].snapshot.URL < items[j].snapshot.URL
	})
	out := make([]jscrawl.HistoricalSnapshot, 0, len(items))
	for _, item := range items {
		out = append(out, item.snapshot)
		if maxSnapshots > 0 && len(out) >= maxSnapshots {
			break
		}
	}
	return out
}

func (s *server) prepareProjectHistoricalJSIntel(entry *runEntry, request searchReq, assets []*models.Asset) (projectAutoJSSubmission, int, error) {
	if entry == nil || entry.ProjectID <= 0 || !request.AutoHistory {
		return projectAutoJSSubmission{}, 0, nil
	}
	project, policy, err := loadProjectAutoJSPolicy(entry.ProjectID)
	if err != nil {
		return projectAutoJSSubmission{}, 0, err
	}
	if project.Status != "active" {
		return projectAutoJSSubmission{}, 0, fmt.Errorf("historical JavaScript intelligence skipped: project status is %s", project.Status)
	}
	snapshots := projectHistoricalSnapshotsFromAssets(assets, policy, 0)
	if len(snapshots) == 0 {
		return projectAutoJSSubmission{}, 0, nil
	}
	seeds := make([]string, 0, len(snapshots))
	for _, snapshot := range snapshots {
		seeds = append(seeds, snapshot.URL)
	}
	concurrency := request.Concurrency
	if concurrency <= 0 || concurrency > 4 {
		concurrency = 4
	}
	discoveryEnabled := true
	body := jsIntelRunRequest{
		ProjectID: entry.ProjectID,
		Name:      "Important historical JavaScript - " + entry.ID,
		Async:     true,
		jscrawlReq: jscrawlReq{
			DiscoverApplications: &discoveryEnabled, ParseAPIDocs: &discoveryEnabled,
			Seeds: seeds, Concurrency: concurrency,
			TimeoutSec:   maxInt(request.HistoryTimeoutSec, 0),
			SameHostOnly: true, AllowExternalJS: false,
			FollowRedirects: true, Proxy: request.Proxy, MaxRetries: 3,
			HistoricalSnapshots: snapshots,
		},
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		return projectAutoJSSubmission{}, len(snapshots), err
	}
	run, created, err := core.SaveProjectJSTriggeredRun(core.ProjectJSRun{
		ProjectID: entry.ProjectID, Name: prepared.name, Seeds: prepared.seedsJSON,
		Config: prepared.storedConfig, Status: "queued", Attempt: 1,
		Trigger: autoHistoricalJSTrigger, SourceRunID: entry.ID, BatchIndex: 0,
	})
	if err != nil {
		return projectAutoJSSubmission{}, len(snapshots), err
	}
	return projectAutoJSSubmission{run: run, prepared: prepared, created: created}, len(snapshots), nil
}

func (s *server) prepareProjectAutoJSIntel(entry *runEntry, request searchReq, assets []*models.Asset) (projectAutoJSSubmission, int, error) {
	if entry == nil || entry.ProjectID <= 0 || !request.AutoJS || request.ReconLoop {
		return projectAutoJSSubmission{}, 0, nil
	}
	project, policy, err := loadProjectAutoJSPolicy(entry.ProjectID)
	if err != nil {
		return projectAutoJSSubmission{}, 0, err
	}
	if project.Status != "active" {
		return projectAutoJSSubmission{}, 0, fmt.Errorf("automatic JavaScript intelligence skipped: project status is %s", project.Status)
	}
	seeds := projectAutoJSSeedsFromAssets(assets, policy, 0)
	if len(seeds) == 0 {
		return projectAutoJSSubmission{}, 0, nil
	}
	concurrency := request.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}
	if concurrency > 32 {
		concurrency = 32
	}
	discoveryEnabled := true
	followDocuments := false
	body := jsIntelRunRequest{
		ProjectID: entry.ProjectID,
		Name:      "Automatic JavaScript intelligence - " + entry.ID,
		Async:     true,
		jscrawlReq: jscrawlReq{
			FollowDocumentLinks:  &followDocuments,
			DiscoverApplications: &discoveryEnabled, ParseAPIDocs: &discoveryEnabled, FollowDiscovered: &discoveryEnabled,
			DynamicBrowser: &request.DynamicJS,
			Seeds:          seeds, Concurrency: concurrency,
			TimeoutSec:   12,
			SameHostOnly: true, AllowExternalJS: true,
			FollowRedirects: true, Proxy: request.Proxy, KnownFiles: true,
			FetchSourceMaps: true, ExtractForms: true, ExcludePatterns: policy.patterns,
			MaxRetries: 1, IgnoreQueryParams: true,
		},
	}
	prepared, err := prepareJSIntelRun(body)
	if err != nil {
		return projectAutoJSSubmission{}, len(seeds), err
	}
	run, created, err := core.SaveProjectJSAutoRun(core.ProjectJSRun{
		ProjectID: entry.ProjectID, Name: prepared.name, Seeds: prepared.seedsJSON,
		Config: prepared.storedConfig, Status: "queued", Attempt: 1,
		Trigger: autoProjectJSTrigger, SourceRunID: entry.ID, BatchIndex: 0,
	})
	if err != nil {
		return projectAutoJSSubmission{}, len(seeds), err
	}
	return projectAutoJSSubmission{run: run, prepared: prepared, created: created}, len(seeds), nil
}

func (s *server) startPreparedProjectAutoJS(submission projectAutoJSSubmission) {
	if submission.created && submission.run.ID > 0 {
		s.startJSIntelJob(submission.run, submission.prepared)
	}
}

func (s *server) enqueueProjectAutoJSIntel(entry *runEntry, request searchReq, assets []*models.Asset) (core.ProjectJSRun, int, error) {
	submission, seeds, err := s.prepareProjectAutoJSIntel(entry, request, assets)
	if err != nil {
		return core.ProjectJSRun{}, seeds, err
	}
	s.startPreparedProjectAutoJS(submission)
	return submission.run, seeds, nil
}
