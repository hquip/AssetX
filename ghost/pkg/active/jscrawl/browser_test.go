package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDynamicBrowserCapturesRuntimeJSAndMetadataWithoutExecutingWrites(t *testing.T) {
	if DynamicBrowserBinary() == "" {
		t.Skip("Chrome/Chromium is required for this integration test")
	}
	var writes, outsideCalls atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideCalls.Add(1) }))
	defer outside.Close()
	outsideURL := strings.Replace(outside.URL, "127.0.0.1", "localhost", 1)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><head></head><body><script>
fetch('/api/runtime?item=123').catch(()=>{});
fetch('/api/create',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:'fixture-private-value'})}).catch(()=>{});
fetch(%q).catch(()=>{});
setTimeout(()=>{const script=document.createElement('script');script.src='/async.js';document.head.appendChild(script);},100);
</script></body></html>`, outsideURL+"/external")
		case "/api/runtime":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		case "/api/create":
			writes.Add(1)
			fmt.Fprint(w, `{"created":true}`)
		case "/async.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch('/api/async').catch(()=>{});`)
		case "/api/async":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	result := Crawl(context.Background(), Config{Seeds: []string{site.URL}, Concurrency: 2, SameHostOnly: true, DynamicBrowser: discoveryFlag(true), DiscoverApplications: discoveryFlag(true)})
	if writes.Load() != 0 || outsideCalls.Load() != 0 {
		t.Fatalf("unexpected browser requests: writes=%d outside=%d", writes.Load(), outsideCalls.Load())
	}
	var rendered bool
	var runtime, asynchronous, writeMetadata bool
	for _, page := range result.Pages {
		if page.BrowserError != "" {
			t.Log(page.BrowserError)
		}
		rendered = rendered || page.Rendered
		for _, entry := range page.RuntimeEndpoints {
			if strings.Contains(entry.URL, "/api/runtime") {
				runtime = true
			}
			if strings.Contains(entry.URL, "/api/async") {
				asynchronous = true
			}
			if strings.Contains(entry.URL, "/api/create") {
				writeMetadata = entry.Method == "POST" && entry.Blocked && len(entry.Parameters) == 1
			}
		}
	}
	if !rendered || !runtime || !asynchronous || !writeMetadata {
		t.Fatalf("dynamic collection missing: rendered=%v runtime=%v async=%v write=%v pages=%d", rendered, runtime, asynchronous, writeMetadata, len(result.Pages))
	}
}
