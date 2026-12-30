package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFallbackHTMLCannotGrowRelativeResourcePaths(t *testing.T) {
	var calls atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><script src="js/app.js"></script><link href="css/app.css" rel="stylesheet"></html>`)
	}))
	defer site.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := Crawl(ctx, Config{Seeds: []string{site.URL + "/"}, Concurrency: 2, SameHostOnly: true})
	if ctx.Err() != nil || calls.Load() > 3 {
		t.Fatalf("fallback recursively expanded: calls=%d stop=%s", calls.Load(), result.StopReason)
	}
	if len(result.Pages) < 2 {
		t.Fatal("root and resource observations must remain visible")
	}
	for _, p := range result.Pages {
		if strings.HasSuffix(p.URL, ".js") && p.CrawlStopReason != "html_instead_of_resource" {
			t.Fatalf("missing fallback classification: %+v", p)
		}
	}
}

func TestDirectoryCyclesDoNotImposeDepthBudget(t *testing.T) {
	for _, u := range []string{"https://a.test/css/css/css/css/a.js", "https://a.test/js/css/js/css/js/css/js/css/a.js"} {
		if !RecursivePath(u) {
			t.Errorf("cycle missed: %s", u)
		}
	}
	for _, u := range []string{"https://a.test/a/b/c/d/e/f/g/h/i/j/file.js", "https://a.test/a/a/file.js", "https://a.test/p?q=css/css/css/css"} {
		if RecursivePath(u) {
			t.Errorf("valid path rejected: %s", u)
		}
	}
}

func TestQueueDoesNotCreateGoroutinePerURL(t *testing.T) {
	hold := make(chan struct{})
	entered := make(chan struct{}, 2)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { entered <- struct{}{}; <-hold }))
	defer site.Close()
	cfg := Config{Seeds: []string{site.URL}, Concurrency: 2, SameHostOnly: true}
	cfg.Normalize()
	c := newCrawler(&cfg)
	ctx, cancel := context.WithCancel(context.Background())
	base := runtime.NumGoroutine()
	for i := 0; i < 1500; i++ {
		c.enqueue(ctx, fmt.Sprintf("%s/p/%d", site.URL, i), "html", 1)
	}
	<-entered
	growth := runtime.NumGoroutine() - base
	cancel()
	close(hold)
	c.wg.Wait()
	if growth > 60 {
		t.Fatalf("1500 pending URLs allocated %d goroutines", growth)
	}
	if c.count.Load() != 1500 {
		t.Fatal("pending URLs must not be truncated")
	}
}

func TestResumeCompactionKeepsUniqueFallbackEvidence(t *testing.T) {
	compact := &ResumeCompactor{}
	a := PageCheckpoint{Page: &Page{URL: "https://a.test/css/app.css", Status: 200, ContentType: "text/html", BodySHA256: "same", References: []string{"https://a.test/css/css/app.css"}, Matches: []*Match{{Rule: "endpoint", Value: "/api/example"}}}}
	b := PageCheckpoint{Page: &Page{URL: "https://a.test/css/css/app.css", Status: 200, ContentType: "text/html", BodySHA256: "same", References: []string{"https://a.test/css/css/css/app.css"}, Matches: []*Match{{Rule: "endpoint", Value: "/api/example"}}}}
	compact.Compact(&a)
	compact.Compact(&b)
	if len(a.Page.Matches) != 1 || len(b.Page.Matches) != 0 || len(a.Page.References) != 0 || len(b.Page.References) != 0 {
		t.Fatal("fallback evidence/dedup is incorrect")
	}
	if a.Page.URL == b.Page.URL {
		t.Fatal("URL observations must remain distinct")
	}
}
