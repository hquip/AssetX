package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestCrawlResumeDoesNotRefetchCompletedPages(t *testing.T) {
	var mu sync.Mutex
	requests := map[string]int{}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<form action="/search"><input name="q"></form><script src="/app.js"></script>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/users?id=1"); const socket = "wss://example.test/events";`)
		case "/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"file":"app.js","sources":["src/app.ts"],"sourcesContent":["fetch('/api/source')"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var checkpoints []PageCheckpoint
	first := Config{
		Seeds: []string{target.URL + "/"}, MaxDepth: 1, MaxPages: 10,
		Concurrency: 1, SameHostOnly: true, ExtractForms: true,
		FetchSourceMaps: true,
	}
	first.OnPageCheckpoint = func(checkpoint PageCheckpoint) {
		checkpoints = append(checkpoints, checkpoint)
		cancel()
	}
	partial := Crawl(ctx, first)
	if len(partial.Pages) != 1 || len(checkpoints) != 1 {
		t.Fatalf("expected one durable page before cancellation, pages=%d checkpoints=%d", len(partial.Pages), len(checkpoints))
	}
	if len(checkpoints[0].Forms) != 1 || checkpoints[0].Completed != 1 {
		t.Fatalf("page-local checkpoint is incomplete: %+v", checkpoints[0])
	}

	resume := &ResumeCheckpoint{}
	for _, checkpoint := range checkpoints {
		resume.Pages = append(resume.Pages, checkpoint.Page)
		resume.Forms = append(resume.Forms, checkpoint.Forms...)
		resume.SourceMaps = append(resume.SourceMaps, checkpoint.SourceMaps...)
		resume.SourceMapMatches = append(resume.SourceMapMatches, checkpoint.SourceMapMatches...)
		resume.Parameters = append(resume.Parameters, checkpoint.Parameters...)
		resume.WebSockets = append(resume.WebSockets, checkpoint.WebSockets...)
	}
	var progress []Progress
	second := first
	second.OnPageCheckpoint = nil
	second.Resume = resume
	second.OnProgress = func(value Progress) { progress = append(progress, value) }
	result := Crawl(context.Background(), second)

	if len(result.Pages) != 3 {
		t.Fatalf("resume should contain restored root and its two references, got %d pages", len(result.Pages))
	}
	if len(result.Forms) != 1 || len(result.SourceMaps) != 1 {
		t.Fatalf("resume lost structured findings: forms=%d maps=%d", len(result.Forms), len(result.SourceMaps))
	}
	if len(result.WebSockets) != 1 || result.WebSockets[0] != "wss://example.test/events" {
		t.Fatalf("resume lost WebSocket findings: %v", result.WebSockets)
	}
	mu.Lock()
	rootRequests, jsRequests := requests["/"], requests["/app.js"]
	mu.Unlock()
	if rootRequests != 1 || jsRequests != 1 {
		t.Fatalf("completed page was fetched again: root=%d js=%d", rootRequests, jsRequests)
	}
	if len(progress) == 0 || progress[len(progress)-1].Completed != 3 || progress[len(progress)-1].Scheduled != 3 {
		t.Fatalf("unexpected resumed progress: %+v", progress)
	}
}

func TestCrawlResumeKnownFiles(t *testing.T) {
	newTarget := func() (*httptest.Server, map[string]int, *sync.Mutex) {
		counts := map[string]int{}
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			counts[r.URL.Path]++
			mu.Unlock()
			if r.URL.Path == "/robots.txt" {
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, "Disallow: /admin\n")
				return
			}
			if r.URL.Path == "/admin" {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "admin")
				return
			}
			http.NotFound(w, r)
		}))
		return server, counts, &mu
	}

	t.Run("missing snapshot reruns discovery", func(t *testing.T) {
		target, counts, mu := newTarget()
		defer target.Close()
		result := Crawl(context.Background(), Config{
			Seeds: []string{target.URL + "/"}, MaxDepth: 1, MaxPages: 20,
			Concurrency: 1, SameHostOnly: true, KnownFiles: true,
			Resume: &ResumeCheckpoint{Pages: []*Page{{URL: target.URL + "/", Source: "seed"}}},
		})
		mu.Lock()
		robots, root, admin := counts["/robots.txt"], counts["/"], counts["/admin"]
		mu.Unlock()
		if robots != 1 || root != 0 || admin != 1 || len(result.KnownFiles) != len(knownFilePaths) {
			t.Fatalf("missing KnownFiles snapshot was not rebuilt: robots=%d root=%d admin=%d files=%d", robots, root, admin, len(result.KnownFiles))
		}
	})

	t.Run("stored snapshot is restored without probes", func(t *testing.T) {
		target, counts, mu := newTarget()
		defer target.Close()
		known := &KnownFile{
			URL: target.URL + "/robots.txt", Status: http.StatusOK, Kind: "robots",
			ExtractedURLs: []string{target.URL + "/admin"},
		}
		result := Crawl(context.Background(), Config{
			Seeds: []string{target.URL + "/"}, MaxDepth: 1, MaxPages: 20,
			Concurrency: 1, SameHostOnly: true, KnownFiles: true,
			Resume: &ResumeCheckpoint{
				Pages:      []*Page{{URL: target.URL + "/", Source: "seed"}},
				KnownFiles: []*KnownFile{known},
			},
		})
		mu.Lock()
		robots, root, admin := counts["/robots.txt"], counts["/"], counts["/admin"]
		mu.Unlock()
		if robots != 0 || root != 0 || admin != 1 || len(result.KnownFiles) != 1 {
			t.Fatalf("stored KnownFiles snapshot was not reused: robots=%d root=%d admin=%d files=%d", robots, root, admin, len(result.KnownFiles))
		}
	})
}

func TestCrawlerBackgroundContextDoesNotLeakWatcher(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	for i := 0; i < 50; i++ {
		cfg := Config{}
		cfg.Normalize()
		crawler := newCrawler(&cfg)
		crawler.run(context.Background(), &Result{})
	}
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	if delta := after - before; delta > 3 {
		t.Fatalf("background crawls leaked context watcher goroutines: before=%d after=%d", before, after)
	}
}

func TestCrawlProgressIsMonotonicUnderConcurrency(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			for index := 0; index < 30; index++ {
				fmt.Fprintf(w, `<a href="/page-%d">page</a>`, index)
			}
			return
		}
		fmt.Fprint(w, "done")
	}))
	defer target.Close()
	var values []Progress
	result := Crawl(context.Background(), Config{
		Seeds: []string{target.URL + "/"}, MaxDepth: 1, MaxPages: 40,
		Concurrency: 12, SameHostOnly: true,
		OnProgress: func(progress Progress) { values = append(values, progress) },
	})
	if len(result.Pages) != 31 {
		t.Fatalf("unexpected page count: %d", len(result.Pages))
	}
	previousCompleted, previousScheduled := 0, 0
	for index, progress := range values {
		if progress.Completed < previousCompleted || progress.Scheduled < previousScheduled || progress.Completed > progress.Scheduled {
			t.Fatalf("progress regressed at %d: previous=%d/%d current=%+v", index, previousCompleted, previousScheduled, progress)
		}
		previousCompleted, previousScheduled = progress.Completed, progress.Scheduled
	}
	if previousCompleted != 31 || previousScheduled != 31 {
		t.Fatalf("unexpected final progress: %d/%d", previousCompleted, previousScheduled)
	}
}
