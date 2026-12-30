package jscrawl

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/netx"
	"golang.org/x/net/publicsuffix"
)

// Crawl runs one full crawl from the supplied seeds. Cancel via ctx.
//
// Pipeline (in order):
//  1. (optional) Fetch known files (robots.txt / sitemap.xml / security.txt /
//     humans.txt) for each unique seed host. Sitemap + robots Allow/Disallow
//     URLs are folded back into the crawl queue as additional "seeds".
//  2. For each seed, recursively fetch HTML + JS up to MaxDepth, capped by
//     MaxPages globally. Same-host filter respects SameHostOnly + IncludeHosts.
//  3. (optional) For each fetched .js, also try <js>.map and recover any
//     embedded sourcesContent[]; scan them for secrets.
//  4. (optional) Extract <form> elements (action / method / inputs).
//  5. Aggregate everything into a Result.
func Crawl(ctx context.Context, cfg Config) *Result {
	cfg.Normalize()
	if taskCfg, ok := netx.ConfigFromContext(ctx); !ok || taskCfg.Proxy == "" {
		if cfg.Proxy != "" {
			taskCfg.Proxy = cfg.Proxy
			ctx = netx.WithConfig(ctx, taskCfg)
		}
	}
	t0 := time.Now()
	res := &Result{Seeds: cfg.Seeds}
	if len(cfg.Seeds) == 0 {
		return res
	}
	c := newCrawler(&cfg)
	c.run(ctx, res)
	finalizeIntelligence(res)
	res.DurationMS = time.Since(t0).Milliseconds()
	return res
}

// crawler bundles the mutable state of a single Crawl invocation. Methods on
// crawler are go-safe; concurrent fetchers serialise on c.mu when appending
// to result slices and consulting the dedup map.
type crawler struct {
	cfg        *Config
	client     *http.Client
	rateLimit  *rateLimiter
	excludes   []*regexp.Regexp
	matches    []*regexp.Regexp // MatchRegex compiled (allowlist)
	extMatch   map[string]bool  // ExtensionMatch as set
	extFilter  map[string]bool  // ExtensionFilter as set
	seedHosts  map[string]bool  // hosts of cfg.Seeds (in-scope by default)
	seedRoots  map[string]bool  // root domains of cfg.Seeds when FieldScope=rdn
	allowHosts map[string]bool  // IncludeHosts (extra in-scope hosts)
	scopeIsRDN bool             // true when FieldScope == "rdn"

	mu            sync.Mutex
	fetched       map[string]bool
	pages         []*Page
	inlineScripts []*InlineScript
	forms         []*Form
	paramSet      map[string]struct{}
	wsSet         map[string]struct{}
	sourceMaps    []*SourceMapInfo
	smMatches     []*Match // secret/endpoint matches recovered from .map
	knownFiles    []*KnownFile

	retries            atomic.Int64
	count              atomic.Int32
	completed          atomic.Int32
	stop               atomic.Bool
	wg                 sync.WaitGroup
	pending            []crawlWork
	workers            int
	gate               chan struct{}
	browserGate        chan struct{}
	callbackMu         sync.Mutex
	progressCompleted  int
	progressScheduled  int
	progressReportedAt time.Time
}

type pageOutcome struct {
	page             *Page
	inlineScripts    []*InlineScript
	forms            []*Form
	sourceMaps       []*SourceMapInfo
	sourceMapMatches []*Match
	parameters       []string
	webSockets       []string
}

func newCrawler(cfg *Config) *crawler {
	c := &crawler{
		cfg:         cfg,
		client:      buildClient(cfg),
		rateLimit:   newRateLimiter(cfg.RatePerSecond),
		seedHosts:   map[string]bool{},
		seedRoots:   map[string]bool{},
		allowHosts:  map[string]bool{},
		extMatch:    toBoolSet(cfg.ExtensionMatch),
		extFilter:   toBoolSet(cfg.ExtensionFilter),
		scopeIsRDN:  cfg.FieldScope == "rdn",
		fetched:     make(map[string]bool),
		paramSet:    make(map[string]struct{}),
		wsSet:       make(map[string]struct{}),
		gate:        make(chan struct{}, cfg.Concurrency),
		browserGate: make(chan struct{}, 1),
	}
	for _, s := range cfg.Seeds {
		if u, err := url.Parse(s); err == nil {
			host := strings.ToLower(u.Host)
			c.seedHosts[host] = true
			if rdn := rootDomain(host); rdn != "" {
				c.seedRoots[rdn] = true
			}
		}
	}
	for _, h := range cfg.IncludeHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			c.allowHosts[h] = true
			if rdn := rootDomain(h); rdn != "" {
				c.seedRoots[rdn] = true
			}
		}
	}
	for _, p := range cfg.ExcludePatterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if re, err := regexp.Compile(p); err == nil {
			c.excludes = append(c.excludes, re)
		}
		// Bad regex is silently ignored — the alternative is failing the
		// whole crawl, which would be brittle UX-wise.
	}
	for _, p := range cfg.MatchRegex {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if re, err := regexp.Compile(p); err == nil {
			c.matches = append(c.matches, re)
		}
	}
	c.restore(cfg.Resume)
	return c
}

func (c *crawler) restore(resume *ResumeCheckpoint) {
	if resume == nil {
		return
	}
	c.forms = append(c.forms, resume.Forms...)
	inlineSeen := make(map[string]struct{}, len(resume.InlineScripts))
	for _, script := range resume.InlineScripts {
		if script == nil {
			continue
		}
		key := script.PageURL + "\x00" + strconv.Itoa(script.Index)
		if _, exists := inlineSeen[key]; exists {
			continue
		}
		inlineSeen[key] = struct{}{}
		c.inlineScripts = append(c.inlineScripts, script)
	}
	c.sourceMaps = append(c.sourceMaps, resume.SourceMaps...)
	c.smMatches = append(c.smMatches, resume.SourceMapMatches...)
	c.knownFiles = append(c.knownFiles, resume.KnownFiles...)
	for _, value := range resume.Parameters {
		value = strings.TrimSpace(value)
		if value != "" {
			c.paramSet[value] = struct{}{}
		}
	}
	for _, value := range resume.WebSockets {
		value = strings.TrimSpace(value)
		if value != "" {
			c.wsSet[value] = struct{}{}
		}
	}
	for _, page := range resume.Pages {
		if page == nil || strings.TrimSpace(page.URL) == "" {
			continue
		}
		key := c.dedupKey(page.URL)
		if page.Historical {
			key = historicalSnapshotKey(c, page.URL, page.ArchiveDigest, page.SnapshotURL)
		}
		if c.fetched[key] {
			continue
		}
		c.fetched[key] = true
		c.pages = append(c.pages, page)
	}
	c.count.Store(int32(len(c.fetched)))
	c.completed.Store(int32(len(c.pages)))
	c.progressCompleted = len(c.pages)
	c.progressScheduled = len(c.fetched)
}

// toBoolSet builds a presence-set out of an already-normalised string slice
// (Normalize() is responsible for trim+lowercase+dot-strip).
func toBoolSet(in []string) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	m := make(map[string]bool, len(in))
	for _, s := range in {
		m[s] = true
	}
	return m
}

// rootDomain returns the effective TLD+1 of host (e.g. "api.example.co.uk"
// -> "example.co.uk"). Falls back to the bare host when the ICANN suffix
// list doesn't contain a match (private TLDs, IPs, raw hostnames).
func rootDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	// Strip port if present.
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	// IPs (v4 / v6 in brackets) are returned as-is so they still match.
	if net.ParseIP(host) != nil || (strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")) {
		return host
	}
	rdn, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || rdn == "" {
		return host
	}
	return rdn
}

func (c *crawler) run(ctx context.Context, res *Result) {
	// Apply CrawlDurationSec by wrapping ctx in an additional timeout. Doing
	// this here (rather than at the public Crawl() call site) keeps the
	// public API stable while still letting Config own the policy.
	if c.cfg.CrawlDurationSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.cfg.CrawlDurationSec)*time.Second)
		defer cancel()
	}
	// Report the inner crawl deadline to callers even when their outer job
	// context still has time left. Evaluate this before the deferred cancel.
	defer func() {
		switch ctx.Err() {
		case context.DeadlineExceeded:
			res.StopReason = "deadline_exceeded"
		case context.Canceled:
			res.StopReason = "canceled"
		}
	}()
	if done := ctx.Done(); done != nil {
		go func() {
			<-done
			c.stop.Store(true)
		}()
	}

	// External-engine fast path: if the user opted into shelling out to the
	// upstream katana binary AND it's actually installed, defer the entire
	// crawl to it. runExternalKatana populates res in-place and returns
	// true; on false (binary missing / run failed) we fall through to the
	// internal pipeline below.
	// The Katana adapter supplies a finite depth by default; the internal
	// crawler preserves unlimited depth when MaxDepth is zero.
	if c.cfg.MaxDepth > 0 && c.cfg.UseExternalKatana && !enabled(c.cfg.DynamicBrowser) && (c.cfg.Resume == nil || len(c.cfg.Resume.Pages) == 0) && c.runExternalKatana(ctx, res) {
		return
	}

	// A restored page is already complete, but its descendants may not be.
	// Replaying references rebuilds the in-memory work queue without issuing
	// another request for the restored URL itself.
	if c.cfg.Resume != nil {
		c.emitProgress("", int(c.completed.Load()), int(c.count.Load()))
		for _, known := range c.knownFiles {
			for _, ref := range known.ExtractedURLs {
				c.enqueue(ctx, ref, "known", 0)
			}
		}
		for _, page := range append([]*Page(nil), c.pages...) {
			if ExpansionStopReason(page) != "" {
				continue
			}
			c.followPageDiscoveries(ctx, page)
			if page == nil || (c.cfg.MaxDepth > 0 && page.Depth >= c.cfg.MaxDepth) {
				continue
			}
			next := nextSource(page)
			for _, ref := range c.expansionReferences(page) {
				if c.shouldFollow(ref) {
					c.enqueue(ctx, ref, next, page.Depth+1)
				}
			}
		}
	}

	// Actual seed pages and scripts are the primary work. Auxiliary discovery
	// must never be a prerequisite for scheduling them.
	for _, s := range c.cfg.Seeds {
		c.enqueue(ctx, s, "seed", 0)
	}
	c.wg.Wait()

	// Use only a bounded share of the remaining time for optional discovery.
	// Returned references still follow the normal scope, depth and page caps.
	if c.cfg.KnownFiles && (c.cfg.Resume == nil || len(c.knownFiles) == 0) {
		discoveryCtx, cancelDiscovery := context.WithTimeout(ctx, knownFileDiscoveryBudget(ctx))
		kfs, extras := fetchKnownFiles(discoveryCtx, c.client, c.cfg.Seeds, c.cfg, c.rateLimit)
		cancelDiscovery()
		c.knownFiles = kfs
		for _, u := range extras {
			c.enqueue(ctx, u, "known", 0)
		}
		c.wg.Wait()
	}
	c.discoverAPIDocuments(ctx)

	// Sort pages for deterministic output.
	sort.Slice(c.pages, func(i, j int) bool { return c.pages[i].URL < c.pages[j].URL })

	res.Pages = c.pages
	sort.Slice(c.inlineScripts, func(i, j int) bool {
		left, right := c.inlineScripts[i], c.inlineScripts[j]
		if left == nil || right == nil {
			return right != nil
		}
		if left.PageURL != right.PageURL {
			return left.PageURL < right.PageURL
		}
		return left.Index < right.Index
	})
	res.InlineScripts = c.inlineScripts
	res.Forms = c.forms
	res.SourceMaps = c.sourceMaps
	res.KnownFiles = c.knownFiles

	// Aggregate parameter / websocket sets to sorted slices.
	res.Parameters = sortedKeys(c.paramSet)
	res.WebSockets = sortedKeys(c.wsSet)

	// Aggregate per-page matches + source-map matches into the top-level
	// endpoint/secret lists.
	res.Endpoints, res.Secrets, res.Stats = aggregate(c.pages, c.smMatches)
	res.Stats.FormsFound = len(c.forms)
	res.Stats.ParamsFound = len(res.Parameters)
	res.Stats.WebSocketsFound = len(res.WebSockets)
	res.Stats.SourceMapsFetched = len(c.sourceMaps)
	res.Stats.KnownFilesFetched = len(c.knownFiles)
	res.Stats.Retries = int(c.retries.Load())
	res.Stats.InlineScriptsFound = len(c.inlineScripts)
}

// enqueue schedules one URL for fetch. Idempotent (dedup via c.fetched);
// respects MaxPages cap and ctx cancellation; fast-paths when c.stop is set.
//
// Filter chain (in order, first failing rule wins):
//  1. ExcludePatterns (regex blocklist)
//  2. ExtensionFilter (lowercase set)
//  3. ExtensionMatch  (lowercase set, only when non-empty)
//  4. MatchRegex      (regex allowlist, only when non-empty)
//
// Every check is a no-op when its config is empty, so the cost on the fast
// path (no filters set) is just two map lookups.
func (c *crawler) enqueue(ctx context.Context, target, source string, depth int) {
	if c.stop.Load() || ctx.Err() != nil {
		return
	}
	if !c.passesEnqueueFilters(target, source) {
		return
	}
	dedupKey := c.dedupKey(target)
	c.mu.Lock()
	if c.fetched[dedupKey] {
		c.mu.Unlock()
		return
	}
	if c.cfg.MaxPages > 0 && int(c.count.Load()) >= c.cfg.MaxPages {
		c.mu.Unlock()
		return
	}
	c.fetched[dedupKey] = true
	scheduled := int(c.count.Add(1))
	completed := int(c.completed.Load())
	c.mu.Unlock()
	c.emitProgress(target, completed, scheduled)

	c.mu.Lock()
	c.pending = append(c.pending, crawlWork{ctx: ctx, target: target, source: source, depth: depth})
	c.wg.Add(1)
	if c.workers < c.cfg.Concurrency {
		c.workers++
		go c.drainWork()
	}
	c.mu.Unlock()
}

type crawlWork struct {
	ctx            context.Context
	target, source string
	depth          int
}

func (c *crawler) drainWork() {
	for {
		c.mu.Lock()
		if len(c.pending) == 0 {
			c.workers--
			c.mu.Unlock()
			return
		}
		work := c.pending[0]
		c.pending[0] = crawlWork{}
		c.pending = c.pending[1:]
		c.mu.Unlock()
		func() { defer c.wg.Done(); c.processWork(work) }()
	}
}

func (c *crawler) processWork(work crawlWork) {
	ctx, target, source, depth := work.ctx, work.target, work.source, work.depth
	if c.stop.Load() || ctx.Err() != nil {
		return
	}
	outcome := c.fetchAndScanSafely(ctx, target, source, depth)
	c.commitPage(outcome)
	if outcome == nil || outcome.page == nil || ExpansionStopReason(outcome.page) != "" {
		return
	}
	c.followPageDiscoveries(ctx, outcome.page)
	if c.cfg.MaxDepth > 0 && depth >= c.cfg.MaxDepth {
		return
	}
	next := nextSource(outcome.page)
	for _, ref := range c.expansionReferences(outcome.page) {
		if c.shouldFollow(ref) {
			c.enqueue(ctx, ref, next, depth+1)
		}
	}
}

func (c *crawler) fetchAndScanSafely(ctx context.Context, target, source string, depth int) (outcome *pageOutcome) {
	defer func() {
		if recovered := recover(); recovered != nil {
			outcome = &pageOutcome{page: &Page{
				URL: target, Source: source, Depth: depth,
				Err: fmt.Sprintf("crawler processing panic: %v", recovered),
			}}
		}
	}()
	return c.fetchAndScan(ctx, target, source, depth)
}

func (c *crawler) emitProgress(currentURL string, completed, scheduled int) {
	if c.cfg.OnProgress == nil {
		return
	}
	c.callbackMu.Lock()
	defer c.callbackMu.Unlock()
	c.emitProgressLocked(currentURL, completed, scheduled)
}

func (c *crawler) emitProgressLocked(currentURL string, completed, scheduled int) {
	completed = maxIntValue(completed, int(c.completed.Load()), c.progressCompleted)
	scheduled = maxIntValue(scheduled, int(c.count.Load()), c.progressScheduled, completed)
	c.progressCompleted = completed
	c.progressScheduled = scheduled
	if !c.progressReportedAt.IsZero() && time.Since(c.progressReportedAt) < time.Second && completed != scheduled && currentURL != "" {
		return
	}
	c.progressReportedAt = time.Now()
	c.cfg.OnProgress(Progress{Completed: completed, Scheduled: scheduled, CurrentURL: currentURL})
}

func (c *crawler) commitPage(outcome *pageOutcome) {
	if outcome == nil || outcome.page == nil {
		return
	}
	// Regex and AST captures can be substrings of a multi-megabyte response.
	// Results retain the finding, not the response's backing allocation.
	for _, matches := range [][]*Match{outcome.page.Matches, outcome.sourceMapMatches} {
		for _, match := range matches {
			if match != nil {
				match.Value = strings.Clone(match.Value)
			}
		}
	}
	// Serialize completion callbacks so callers always observe monotonic
	// completed counts, even though fetches themselves remain concurrent.
	c.callbackMu.Lock()
	c.mu.Lock()
	c.pages = append(c.pages, outcome.page)
	c.inlineScripts = append(c.inlineScripts, outcome.inlineScripts...)
	c.forms = append(c.forms, outcome.forms...)
	c.sourceMaps = append(c.sourceMaps, outcome.sourceMaps...)
	c.smMatches = append(c.smMatches, outcome.sourceMapMatches...)
	for _, value := range outcome.parameters {
		if value = strings.TrimSpace(value); value != "" {
			c.paramSet[value] = struct{}{}
		}
	}
	for _, value := range outcome.webSockets {
		if value = strings.TrimSpace(value); value != "" {
			c.wsSet[value] = struct{}{}
		}
	}
	completed := int(c.completed.Add(1))
	scheduled := int(c.count.Load())
	completed = maxIntValue(completed, c.progressCompleted)
	scheduled = maxIntValue(scheduled, c.progressScheduled, completed)
	c.progressCompleted = completed
	c.progressScheduled = scheduled
	c.mu.Unlock()

	checkpoint := PageCheckpoint{
		Page: outcome.page, InlineScripts: outcome.inlineScripts, Forms: outcome.forms, SourceMaps: outcome.sourceMaps,
		SourceMapMatches: outcome.sourceMapMatches,
		Parameters:       append([]string(nil), outcome.parameters...),
		WebSockets:       append([]string(nil), outcome.webSockets...),
		Completed:        completed, Scheduled: scheduled, CurrentURL: outcome.page.URL,
	}
	if c.cfg.OnPageCheckpoint != nil {
		c.cfg.OnPageCheckpoint(checkpoint)
	}
	if c.cfg.OnProgress != nil {
		c.emitProgressLocked(outcome.page.URL, completed, scheduled)
	}
	c.callbackMu.Unlock()
}

func maxIntValue(values ...int) int {
	maximum := 0
	for _, value := range values {
		if value > maximum {
			maximum = value
		}
	}
	return maximum
}

// fetchAndScan: single-page work unit. Performs the fetch (with retries +
// rate limit), runs body scanners, extracts references, and (when enabled)
// extracts forms / source maps / WebSocket URLs.
func (c *crawler) fetchAndScan(ctx context.Context, target, source string, depth int) *pageOutcome {
	t0 := time.Now()
	p := &Page{URL: target, Source: source, Depth: depth}
	if parsed, err := url.Parse(target); err == nil {
		host := strings.ToLower(parsed.Host)
		p.ExternalDependency = !c.seedHosts[host] && !c.allowHosts[host] && !c.discoveryInScope(target) && !(c.scopeIsRDN && c.seedRoots[rootDomain(host)])
	}
	outcome := &pageOutcome{page: p, parameters: collectParams(target)}

	body, status, ct, err := c.do(ctx, target)
	p.Status = status
	p.ContentType = ct
	if err != nil {
		p.Err = err.Error()
		p.DurationMS = time.Since(t0).Milliseconds()
		return outcome
	}
	p.BodyLen = len(body)
	p.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256(body))

	bodyStr := string(body)
	p.BodyIsHTML = strings.Contains(strings.ToLower(ct), "html") || looksLikeHTMLDocument(bodyStr)
	p.Matches = scanBody(bodyStr)
	if c.cfg.HaE != nil {
		reqLine, reqHeader := haeRequest(target, c.cfg)
		p.HaEMatches = c.cfg.HaE.Apply(hae.Message{
			RequestLine: reqLine, RequestHeader: reqHeader,
			ResponseLine:   fmt.Sprintf("HTTP/1.1 %d", status),
			ResponseHeader: "Content-Type: " + ct,
			ResponseBody:   bodyStr,
		})
	}
	p.References = extractReferences(target, bodyStr, ct)
	if p.BodyIsHTML {
		p.ResourceReferences = extractReferencesWithLinks(target, bodyStr, ct, false)
	}
	p.CrawlStopReason = ExpansionStopReason(p)
	if p.CrawlStopReason != "" {
		p.References = nil
		p.ResourceReferences = nil
	}

	// Aggregate WebSocket URLs out of any body.
	for _, m := range wsURLPattern.FindAllStringSubmatch(bodyStr, -1) {
		if len(m) >= 2 {
			outcome.webSockets = appendUniqueString(outcome.webSockets, m[1])
			p.Matches = appendUniqueMatch(p.Matches, &Match{
				Type: "endpoint", Rule: "websocket_url", Value: m[1], Severity: "info",
			})
		}
	}

	ctLower := strings.ToLower(ct)
	isHTML := strings.Contains(ctLower, "html") || looksLikeHTMLDocument(bodyStr)
	isJS := !isHTML && isJavaScriptPage(p)
	// Named GraphQL operations are useful even when the bundle only exposes a
	// shared /graphql URL. For HTML, the inline-script pass below limits this
	// to executable blocks; for JS/GraphQL responses scan the body directly.
	if isJS || strings.Contains(ctLower, "graphql") {
		p.Matches = append(p.Matches, extractGraphQLOperations(bodyStr)...)
	}

	// Inline executable scripts are scanned independently so a page-embedded
	// bootstrap/config block appears in the JS inventory alongside external
	// bundles. Their findings are merged into the parent page for aggregation.
	if isHTML {
		outcome.inlineScripts = c.scanInlineScripts(p, bodyStr)
	}

	// Extract HTML forms; aggregate their input names into Parameters.
	if c.cfg.ExtractForms && isHTML {
		forms := extractForms(target, bodyStr)
		if len(forms) > 0 {
			outcome.forms = forms
			for _, f := range forms {
				for _, in := range f.Inputs {
					outcome.parameters = appendUniqueString(outcome.parameters, in.Name)
				}
			}
		}
	}

	// AST endpoint extraction on JS bodies (opt-in, slower but more thorough).
	// Findings are merged into p.Matches alongside the regex pass; the
	// aggregator dedupes by Rule|Value so overlapping hits don't double up.
	c.inspectPageDiscovery(p, bodyStr, isJS, isHTML)

	// Try fetching a sibling .map for any .js URL.
	if c.cfg.FetchSourceMaps && isJS {
		if info, ms := tryFetchSourceMap(ctx, c.client, target, c.cfg, c.rateLimit); info != nil {
			outcome.sourceMaps = append(outcome.sourceMaps, info)
			outcome.sourceMapMatches = append(outcome.sourceMapMatches, ms...)
			c.classifyDiscoveries(info.Discoveries)
			for _, item := range info.Discoveries {
				p.Discoveries = appendDiscovery(p.Discoveries, item)
			}
		}
	}

	p.DurationMS = time.Since(t0).Milliseconds()
	if isHTML && p.CrawlStopReason == "" && enabled(c.cfg.DynamicBrowser) && source != "browser-network" {
		c.renderDynamicPage(ctx, outcome)
	}
	return outcome
}

func appendUniqueString(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, strings.Clone(value))
}

func haeRequest(target string, cfg *Config) (string, string) {
	parsed, _ := url.Parse(target)
	requestURI := "/"
	host := ""
	if parsed != nil {
		if parsed.RequestURI() != "" {
			requestURI = parsed.RequestURI()
		}
		host = parsed.Host
	}
	line := "GET " + requestURI + " HTTP/1.1"
	headers := []string{"Host: " + host, "User-Agent: " + cfg.UserAgent}
	keys := make([]string, 0, len(cfg.Headers))
	for key := range cfg.Headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.EqualFold(key, "Host") || strings.EqualFold(key, "User-Agent") || strings.EqualFold(key, "Cookie") {
			continue
		}
		headers = append(headers, key+": "+cfg.Headers[key])
	}
	if cfg.Cookie != "" {
		headers = append(headers, "Cookie: "+cfg.Cookie)
	}
	return line, strings.Join(headers, "\r\n")
}

// do is the central HTTP fetch helper used by every code path that needs
// raw bytes (the main crawler, knownfiles.go, sourcemap.go). It handles:
//   - rate limiting (per-host token bucket)
//   - custom UA / Headers / Cookie
//   - body cap (MaxBodyBytes)
//   - automatic retries on transient errors / 5xx
//
// Returns the body (truncated to MaxBodyBytes), the final HTTP status (0 if
// we never got a response), the response Content-Type, and any error.
func (c *crawler) do(ctx context.Context, target string) ([]byte, int, string, error) {
	return do(ctx, c.client, target, c.cfg, c.rateLimit)
}

// matchesExclude returns true if any compiled exclude pattern fires.
func (c *crawler) matchesExclude(target string) bool {
	for _, re := range c.excludes {
		if re.MatchString(target) {
			return true
		}
	}
	return false
}

// passesEnqueueFilters bundles all the URL-level admission checks. "seed"-
// sourced URLs always pass extension-based filters so the crawl can
// bootstrap (we don't want users dropping HTML seeds when they only want
// .js results -- HTML is the source of those references).
func (c *crawler) passesEnqueueFilters(target, source string) bool {
	if source != "seed" && RecursivePath(target) {
		return false
	}
	if c.matchesExclude(target) {
		return false
	}
	ext := urlExtension(target)
	if source != "seed" && len(c.extFilter) > 0 && c.extFilter[ext] {
		return false
	}
	if source != "seed" && len(c.extMatch) > 0 && ext != "" && !c.extMatch[ext] {
		return false
	}
	// MatchRegex (allowlist) is also seed-exempt: seeds must always pass so
	// the crawl can bootstrap. Otherwise a user who wants only `/api/`
	// results couldn't ever start from `/`.
	if source != "seed" && len(c.matches) > 0 {
		hit := false
		for _, re := range c.matches {
			if re.MatchString(target) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// dedupKey is what we feed into c.fetched to decide if a URL is already
// scheduled. Default is the URL itself; with IgnoreQueryParams it strips
// the query+fragment so /foo?a=1 and /foo?a=2 collapse into one fetch.
func (c *crawler) dedupKey(target string) string {
	if !c.cfg.IgnoreQueryParams {
		return target
	}
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// urlExtension returns the lowercased file extension (without dot) of a
// URL's path, or "" when there isn't one. Used by ExtensionMatch /
// ExtensionFilter -- both work in the same lowercase / no-dot space.
func urlExtension(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return ""
	}
	p := u.Path
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(p), "."))
	return ext
}

func (c *crawler) recordParam(name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	c.mu.Lock()
	c.paramSet[name] = struct{}{}
	c.mu.Unlock()
}

func (c *crawler) recordWS(u string) {
	u = strings.TrimSpace(u)
	if u == "" {
		return
	}
	c.mu.Lock()
	c.wsSet[u] = struct{}{}
	c.mu.Unlock()
}

// shouldFollow applies SameHostOnly + AllowExternalJS + IncludeHosts +
// FieldScope. Note this is the FOLLOW gate (parent -> child reference);
// admission filters (ExcludePatterns / Match / Ext*) are handled in
// passesEnqueueFilters and run later inside enqueue itself.
func (c *crawler) shouldFollow(ref string) bool {
	if c.cfg.AllowURL != nil && !c.cfg.AllowURL(ref) {
		return false
	}
	if c.matchesExclude(ref) {
		return false
	}
	u, err := url.Parse(ref)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Host)
	if c.seedHosts[host] || c.allowHosts[host] {
		return true
	}
	if enabled(c.cfg.FollowDiscovered) && len(c.cfg.DiscoveryRoots) > 0 && c.discoveryInScope(ref) {
		return true
	}
	// FieldScope=rdn: allow any host whose effective TLD+1 matches a seed
	// host's TLD+1. "api.example.com" + "www.example.com" both pass with
	// seed = "example.com".
	if c.scopeIsRDN {
		if rdn := rootDomain(host); rdn != "" && c.seedRoots[rdn] {
			return true
		}
	}
	// Cross-host: allow .js URLs only if AllowExternalJS, skip otherwise.
	if c.cfg.SameHostOnly {
		if c.cfg.AllowExternalJS && hasJavaScriptPath(u.String()) {
			return true
		}
		return false
	}
	return true
}

// nextSource translates a parent page's source/CT into the child's source tag.
func nextSource(parent *Page) string {
	if parent == nil {
		return "html"
	}
	if isJavaScriptPage(parent) {
		return "js"
	}
	return "html"
}

// ----- Free helpers used by knownfiles.go / sourcemap.go too -----

// do is the package-level low-level HTTP fetch helper. We keep both a method
// (crawler.do) and a free function so files like knownfiles.go can call it
// without being forced to construct a crawler.
//
// rl is optional (nil = unlimited). Counted retries don't trigger extra
// rate-limit waits (the wait happens once before the first request) — the
// retry path keeps the original "slot" so we don't double-pay.
//
// Returns the body (truncated to cfg.MaxBodyBytes), HTTP status (0 on
// connect failure), Content-Type, and any error after retries are exhausted.
func do(ctx context.Context, client *http.Client, target string, cfg *Config, rl *rateLimiter) ([]byte, int, string, error) {
	if cfg.AllowURL != nil && !cfg.AllowURL(target) {
		return nil, 0, "", fmt.Errorf("URL outside project scope")
	}
	var (
		lastBody []byte
		lastCT   string
		lastErr  error
		status   int
	)
	if err := rl.wait(ctx, target); err != nil {
		return nil, 0, "", err
	}
	attempts := cfg.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if ctx.Err() != nil {
			return lastBody, status, lastCT, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, 0, "", err
		}
		req.Header.Set("User-Agent", cfg.UserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/javascript,text/javascript,*/*;q=0.8")
		for k, v := range cfg.Headers {
			if k == "" {
				continue
			}
			req.Header.Set(k, v)
		}
		if cfg.Cookie != "" {
			req.Header.Set("Cookie", cfg.Cookie)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if isRetryable(err) && attempt < attempts-1 {
				continue
			}
			return lastBody, status, lastCT, err
		}
		status = resp.StatusCode
		lastCT = resp.Header.Get("Content-Type")

		body, rerr := readCrawlBody(resp.Body, cfg.MaxBodyBytes)
		_ = resp.Body.Close()
		lastBody = body
		if rerr != nil {
			lastErr = rerr
			if attempt < attempts-1 {
				continue
			}
			return lastBody, status, lastCT, rerr
		}
		// 5xx is retryable up to MaxRetries.
		if status >= 500 && status <= 599 && attempt < attempts-1 {
			continue
		}
		return body, status, lastCT, nil
	}
	return lastBody, status, lastCT, lastErr
}

// isRetryable returns true for net errors worth retrying (timeout, refused,
// reset). DNS NXDOMAIN and TLS errors are NOT retried — they won't fix on
// retry and just waste the budget.
func isRetryable(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := err.Error()
	for _, marker := range []string{
		"connection reset",
		"connection refused",
		"i/o timeout",
		"server closed",
		"unexpected EOF",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// buildClient wires a *http.Client tuned for crawling: TLS-skip, capped
// redirects, configurable timeout, optional Proxy, optional cookie jar.
func buildClient(cfg *Config) *http.Client {
	transport := &http.Transport{
		Proxy:                 netx.ProxyFunc,
		DialContext:           netx.DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: cfg.Timeout,
	}
	c := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: &credentialOriginTransport{next: transport, cfg: cfg},
	}
	// A cookie jar lets us preserve session cookies across redirects + .map
	// fetches even if the user only set the initial Cookie via Config.Cookie
	// header.
	if jar, err := cookiejar.New(nil); err == nil {
		c.Jar = jar
	}
	if !cfg.FollowRedirects {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if cfg.AllowURL != nil && !cfg.AllowURL(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if cfg.SameHostOnly && !crawlRedirectInScope(cfg, req, via) {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return c
}

func crawlRedirectInScope(cfg *Config, req *http.Request, via []*http.Request) bool {
	if cfg == nil || req == nil || req.URL == nil || len(via) == 0 || via[0] == nil || via[0].URL == nil {
		return false
	}
	nextHost := strings.ToLower(req.URL.Hostname())
	originHost := strings.ToLower(via[0].URL.Hostname())
	if nextHost == "" || originHost == "" {
		return false
	}
	// Explicit external JavaScript may redirect within its own host without
	// promoting arbitrary third-party pages into the crawl scope.
	if nextHost == originHost {
		return true
	}
	allowedHosts := make(map[string]struct{}, len(cfg.Seeds)+len(cfg.IncludeHosts))
	allowedRoots := map[string]struct{}{}
	for _, raw := range append(append([]string(nil), cfg.Seeds...), cfg.IncludeHosts...) {
		host := strings.TrimSpace(strings.ToLower(raw))
		if parsed, err := url.Parse(host); err == nil && parsed.Hostname() != "" {
			host = strings.ToLower(parsed.Hostname())
		} else if splitHost, _, err := net.SplitHostPort(host); err == nil {
			host = strings.ToLower(splitHost)
		}
		host = strings.Trim(host, "[]")
		if host == "" {
			continue
		}
		allowedHosts[host] = struct{}{}
		if root := rootDomain(host); root != "" {
			allowedRoots[root] = struct{}{}
		}
	}
	if _, ok := allowedHosts[nextHost]; ok {
		return true
	}
	if strings.EqualFold(cfg.FieldScope, "rdn") {
		_, ok := allowedRoots[rootDomain(nextHost)]
		return ok
	}
	return false
}

// extractReferences finds same-page links + JS imports relative to baseURL.
// HTML pages contribute <script src> + <link rel=preload> + <a href> + <img>
// + <iframe>; JS bodies contribute every "[^"]+\.js" string. All values are
// resolved to absolute URLs.
func extractReferences(baseURL, body, contentType string) []string {
	return extractReferencesWithLinks(baseURL, body, contentType, true)
}

func extractReferencesWithLinks(baseURL, body, contentType string, followLinks bool) []string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	out := make([]string, 0, 16)
	seen := make(map[string]struct{})
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") || strings.HasPrefix(raw, "tel:") {
			return
		}
		ref, err := base.Parse(raw)
		if err != nil {
			return
		}
		// Drop fragments — they're never new resources.
		ref.Fragment = ""
		s := ref.String()
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "html") || looksLikeHTMLDocument(body) {
		if doc, err := goquery.NewDocumentFromReader(strings.NewReader(body)); err == nil {
			doc.Find("script[src]").Each(func(_ int, s *goquery.Selection) {
				if v, ok := s.Attr("src"); ok {
					add(v)
				}
			})
			doc.Find("link[href]").Each(func(_ int, s *goquery.Selection) {
				rel, _ := s.Attr("rel")
				rel = strings.ToLower(strings.TrimSpace(rel))
				// Tokenise rel because HTML permits multiple relation names.
				for _, token := range strings.Fields(rel) {
					if token == "modulepreload" || token == "preload" || token == "prefetch" || token == "manifest" || token == "stylesheet" {
						if v, ok := s.Attr("href"); ok {
							add(v)
						}
						break
					}
				}
			})
			if followLinks {
				doc.Find("a[href]").Each(func(_ int, s *goquery.Selection) {
					if v, ok := s.Attr("href"); ok {
						add(v)
					}
				})
			}
			doc.Find("iframe[src]").Each(func(_ int, s *goquery.Selection) {
				if v, ok := s.Attr("src"); ok {
					add(v)
				}
			})
			// <form action="..."> -- the form harvester uses these too, but
			// it's nice to also follow them as URLs (often /login pages).
			doc.Find("form[action]").Each(func(_ int, s *goquery.Selection) {
				if v, ok := s.Attr("action"); ok {
					add(v)
				}
			})
		}
	}

	// Always also scan the raw body for ".js" string literals — works for
	// inline <script> bodies, JS bundles, and any text/plain response.
	for _, m := range jsURLPattern.FindAllStringSubmatch(body, -1) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	return out
}

// scanBody runs every rule against text and returns deduplicated matches.
func scanBody(text string) []*Match {
	if len(text) == 0 {
		return nil
	}
	out := make([]*Match, 0, 8)
	seen := make(map[string]struct{})
	for _, ru := range rules {
		matches := ru.Re.FindAllStringSubmatch(text, -1)
		for _, m := range matches {
			val := m[0]
			if ru.Group > 0 && ru.Group < len(m) {
				val = m[ru.Group]
			}
			val = strings.TrimSpace(val)
			if len(val) < ru.MinLen {
				continue
			}
			key := ru.Name + "|" + val
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, &Match{
				Type:     ru.Type,
				Rule:     ru.Name,
				Value:    maybeRedact(ru.Type, val),
				Severity: ru.Severity,
			})
		}
	}
	return out
}

// maybeRedact obfuscates the middle of secret values so the output is safe to
// share in tickets/screenshots, while preserving enough prefix/suffix to
// confirm the find.
func maybeRedact(kind, v string) string {
	if kind != "secret" || len(v) < 12 {
		return v
	}
	keep := 4
	return v[:keep] + strings.Repeat("*", len(v)-2*keep) + v[len(v)-keep:]
}

// aggregate folds per-page matches + source-map matches into deduplicated,
// sorted top-level lists.
func aggregate(pages []*Page, extraMatches []*Match) ([]string, []*Match, Stats) {
	var stats Stats
	endpointSet := map[string]struct{}{}
	secretMap := map[string]*Match{}

	consume := func(ms []*Match) {
		for _, m := range ms {
			if m == nil {
				continue
			}
			switch m.Type {
			case "endpoint":
				endpointSet[m.Value] = struct{}{}
			case "secret":
				key := m.Rule + "|" + m.Value
				if _, ok := secretMap[key]; !ok {
					secretMap[key] = m
				}
			}
		}
	}

	for _, p := range pages {
		stats.PagesFetched++
		if p.Err != "" {
			stats.Errors++
		}
		if isJavaScriptPage(p) {
			stats.JSFiles++
		}
		consume(p.Matches)
	}
	consume(extraMatches)

	endpoints := make([]string, 0, len(endpointSet))
	for k := range endpointSet {
		endpoints = append(endpoints, k)
	}
	sort.Strings(endpoints)
	stats.EndpointsFound = len(endpoints)

	secrets := make([]*Match, 0, len(secretMap))
	for _, m := range secretMap {
		secrets = append(secrets, m)
	}
	sort.Slice(secrets, func(i, j int) bool {
		if secrets[i].Rule != secrets[j].Rule {
			return secrets[i].Rule < secrets[j].Rule
		}
		return secrets[i].Value < secrets[j].Value
	})
	stats.SecretsFound = len(secrets)
	return endpoints, secrets, stats
}

// sortedKeys returns a sorted slice of the keys of any string-set map.
func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
