package jscrawl

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

type RuntimeEndpoint struct {
	URL        string   `json:"url"`
	Method     string   `json:"method"`
	Source     string   `json:"source"`
	Parameters []string `json:"parameters,omitempty"`
	InScope    bool     `json:"in_scope"`
	Blocked    bool     `json:"blocked"`
	Reason     string   `json:"reason,omitempty"`
}

func DynamicBrowserBinary() string {
	if override := os.Getenv("GHOST_BROWSER_BIN"); override != "" {
		if absolute, err := filepath.Abs(override); err == nil {
			if info, err := os.Stat(absolute); err == nil && !info.IsDir() {
				return absolute
			}
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	for _, path := range []string{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func runtimeParameters(request *http.Request, body string) []string {
	values := map[string]bool{}
	for name := range request.URL.Query() {
		values[name] = true
	}
	var object map[string]any
	if json.Unmarshal([]byte(body), &object) == nil {
		for name := range object {
			values[name] = true
		}
	}
	return sortedBooleanKeys(values)
}

func (c *crawler) renderDynamicPage(parent context.Context, outcome *pageOutcome) {
	pageRecord := outcome.page
	binary := c.cfg.BrowserBin
	if binary == "" {
		binary = DynamicBrowserBinary()
	}
	if binary == "" {
		pageRecord.BrowserError = "browser_not_installed"
		return
	}
	select {
	case c.browserGate <- struct{}{}:
	case <-parent.Done():
		return
	}
	defer func() { <-c.browserGate }()
	ctx, cancel := context.WithTimeout(parent, max(20*time.Second, c.cfg.Timeout))
	defer cancel()
	profile, err := os.MkdirTemp("", "ghost-dynamic-")
	if err != nil {
		pageRecord.BrowserError = "browser_profile_unavailable"
		return
	}
	start := launcher.New().Bin(binary).HeadlessNew(true).Context(ctx).UserDataDir(profile).Logger(io.Discard)
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		start.NoSandbox(true)
	}
	endpoint, err := start.Launch()
	if err != nil {
		_ = os.RemoveAll(profile)
		pageRecord.BrowserError = "browser_launch_failed"
		return
	}
	browser := rod.New().ControlURL(endpoint).Context(ctx)
	if err = browser.Connect(); err != nil {
		start.Kill()
		start.Cleanup()
		pageRecord.BrowserError = "browser_connection_failed"
		return
	}
	defer func() { _ = browser.Context(context.Background()).Close(); start.Kill(); start.Cleanup() }()
	page, err := browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		pageRecord.BrowserError = "browser_page_failed"
		return
	}
	_ = proto.NetworkSetBypassServiceWorker{Bypass: true}.Call(page)
	_, _ = page.EvalOnNewDocument(`(()=>{for(const name of ['Worker','SharedWorker','WebSocket','WebTransport','RTCPeerConnection']){try{Object.defineProperty(window,name,{value:function(){throw new Error('Unavailable in collection context')}})}catch(_){}}})()`)
	router := page.HijackRequests()
	var mutex sync.Mutex
	var handlers sync.WaitGroup
	closing := false
	var runtimeEntries []RuntimeEndpoint
	var captured []*pageOutcome
	seen := map[string]bool{}
	_ = router.Add("*", "", func(hijack *rod.Hijack) {
		mutex.Lock()
		if closing {
			mutex.Unlock()
			hijack.Response.Fail(proto.NetworkErrorReasonAborted)
			return
		}
		handlers.Add(1)
		mutex.Unlock()
		defer handlers.Done()
		request := hijack.Request.Req().Clone(ctx)
		target := request.URL.String()
		method := strings.ToUpper(request.Method)
		allowed := c.discoveryInScope(target) || (hijack.Request.Type() == proto.NetworkResourceTypeScript && c.cfg.AllowExternalJS && c.shouldFollow(target))
		readonly := method == "GET" || method == "HEAD" || method == "OPTIONS"
		kind := hijack.Request.Type()
		entry := RuntimeEndpoint{URL: canonicalDiscoveryURL(pageRecord.URL, target), Method: method, Source: pageRecord.URL, Parameters: runtimeParameters(request, hijack.Request.Body()), InScope: c.discoveryInScope(target)}
		if !allowed {
			entry.Blocked = true
			entry.Reason = "outside_project_scope"
		} else if !readonly {
			entry.Blocked = true
			entry.Reason = "operation_recorded_without_execution"
		}
		if kind == proto.NetworkResourceTypeXHR || kind == proto.NetworkResourceTypeFetch || !readonly {
			mutex.Lock()
			runtimeEntries = append(runtimeEntries, entry)
			mutex.Unlock()
		}
		if !allowed || !readonly || kind == proto.NetworkResourceTypeImage || kind == proto.NetworkResourceTypeFont || kind == proto.NetworkResourceTypeMedia {
			hijack.Response.Fail(proto.NetworkErrorReasonBlockedByClient)
			return
		}
		if c.matchesExclude(target) {
			hijack.Response.Fail(proto.NetworkErrorReasonBlockedByClient)
			return
		}
		if c.rateLimit.wait(ctx, target) != nil {
			hijack.Response.Fail(proto.NetworkErrorReasonAborted)
			return
		}
		request.Header = request.Header.Clone()
		request.Header.Del("Accept-Encoding")
		for name, value := range c.cfg.Headers {
			request.Header.Set(name, value)
		}
		if c.cfg.Cookie != "" {
			request.Header.Set("Cookie", c.cfg.Cookie)
		}
		response, fetchErr := c.client.Do(request)
		if fetchErr != nil {
			hijack.Response.Fail(proto.NetworkErrorReasonFailed)
			return
		}
		defer response.Body.Close()
		body, readErr := readCrawlBody(response.Body, c.cfg.MaxBodyBytes)
		if readErr != nil {
			hijack.Response.Fail(proto.NetworkErrorReasonFailed)
			return
		}
		hijack.Response.Payload().ResponseCode = response.StatusCode
		for name, values := range response.Header {
			if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Content-Encoding") {
				continue
			}
			for _, value := range values {
				hijack.Response.SetHeader(name, value)
			}
		}
		hijack.Response.SetBody(body)
		if target == pageRecord.URL || kind == proto.NetworkResourceTypeDocument {
			return
		}
		key := c.dedupKey(target)
		mutex.Lock()
		if seen[key] {
			mutex.Unlock()
			return
		}
		seen[key] = true
		mutex.Unlock()
		c.mu.Lock()
		if c.fetched[key] || (c.cfg.MaxPages > 0 && int(c.count.Load()) >= c.cfg.MaxPages) {
			c.mu.Unlock()
			return
		}
		c.fetched[key] = true
		c.count.Add(1)
		c.mu.Unlock()
		capturedPage := &Page{URL: canonicalDiscoveryURL(pageRecord.URL, target), Source: "browser-network", Status: response.StatusCode, ContentType: response.Header.Get("Content-Type"), BodyLen: len(body), BodySHA256: fmt.Sprintf("%x", sha256.Sum256(body))}
		capturedPage.Matches = scanBody(string(body))
		capturedPage.References = extractReferences(target, string(body), capturedPage.ContentType)
		c.inspectPageDiscovery(capturedPage, string(body), isJavaScriptPage(capturedPage), strings.Contains(capturedPage.ContentType, "html"))
		mutex.Lock()
		captured = append(captured, &pageOutcome{page: capturedPage, parameters: collectParams(target)})
		mutex.Unlock()
	})
	go router.Run()
	waitIdle := page.WaitRequestIdle(800*time.Millisecond, nil, nil, nil)
	err = page.Navigate(pageRecord.URL)
	if err == nil {
		waitIdle()
	}
	if err == nil && ctx.Err() == nil {
		if html, htmlErr := page.HTML(); htmlErr == nil {
			if c.cfg.MaxBodyBytes > 0 && int64(len(html)) > c.cfg.MaxBodyBytes {
				html = html[:c.cfg.MaxBodyBytes]
			}
			pageRecord.Rendered = true
			pageRecord.RenderedSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(html)))
			for _, ref := range extractReferences(pageRecord.URL, html, "text/html") {
				pageRecord.References = appendUniqueString(pageRecord.References, ref)
			}
			outcome.inlineScripts = append(outcome.inlineScripts, c.scanInlineScripts(pageRecord, html)...)
			c.inspectPageDiscovery(pageRecord, html, false, true)
		}
	} else {
		if errors.Is(ctx.Err(), context.Canceled) {
			pageRecord.BrowserError = "browser_cancelled"
		} else {
			pageRecord.BrowserError = "browser_deadline_or_navigation_error"
		}
	}
	_ = router.Stop()
	mutex.Lock()
	closing = true
	mutex.Unlock()
	handlers.Wait()
	mutex.Lock()
	entries := append([]RuntimeEndpoint(nil), runtimeEntries...)
	children := append([]*pageOutcome(nil), captured...)
	mutex.Unlock()
	for _, entry := range entries {
		if entry.URL == "" {
			continue
		}
		pageRecord.RuntimeEndpoints = append(pageRecord.RuntimeEndpoints, entry)
		pageRecord.Matches = appendUniqueMatch(pageRecord.Matches, &Match{Type: "endpoint", Rule: "browser_runtime_request", Value: entry.URL, Method: entry.Method, Severity: "info"})
		for _, name := range entry.Parameters {
			outcome.parameters = appendUniqueString(outcome.parameters, name)
		}
	}
	sort.Slice(pageRecord.RuntimeEndpoints, func(i, j int) bool {
		return pageRecord.RuntimeEndpoints[i].URL+pageRecord.RuntimeEndpoints[i].Method < pageRecord.RuntimeEndpoints[j].URL+pageRecord.RuntimeEndpoints[j].Method
	})
	for _, child := range children {
		c.commitPage(child)
		c.followPageDiscoveries(parent, child.page)
		for _, ref := range child.page.References {
			if c.shouldFollow(ref) {
				c.enqueue(parent, ref, "js", 1)
			}
		}
	}
}
