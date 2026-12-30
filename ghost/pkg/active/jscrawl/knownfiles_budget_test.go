package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestKnownFilesTimeoutLeavesTimeForSeedJavaScript(t *testing.T) {
	var discoveryRequests atomic.Int32
	var scriptFetched atomic.Bool
	var discoveryBeforeScript atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<script src="/app.js"></script>`)
		case "/app.js":
			scriptFetched.Store(true)
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `const endpoint = "/api/example";`)
		default:
			if !scriptFetched.Load() {
				discoveryBeforeScript.Store(true)
			}
			discoveryRequests.Add(1)
			<-r.Context().Done()
		}
	}))
	defer target.Close()
	result := Crawl(context.Background(), Config{
		Seeds: []string{target.URL + "/"}, MaxDepth: 1, MaxPages: 2,
		Concurrency: 1, Timeout: 2 * time.Second, SameHostOnly: true,
		KnownFiles: true, CrawlDurationSec: 1,
	})
	if result.Stats.PagesFetched != 2 || result.Stats.JSFiles != 1 {
		t.Fatalf("auxiliary discovery exhausted the crawl: pages=%d JS=%d", result.Stats.PagesFetched, result.Stats.JSFiles)
	}
	if discoveryRequests.Load() != 1 || len(result.KnownFiles) != 1 {
		t.Fatalf("discovery continued after cancellation: requests=%d records=%d", discoveryRequests.Load(), len(result.KnownFiles))
	}
	if discoveryBeforeScript.Load() {
		t.Fatal("auxiliary discovery was scheduled before actual JavaScript")
	}
	if result.StopReason != "" {
		t.Fatalf("auxiliary cancellation must not cancel the main crawl: %s", result.StopReason)
	}
	if !strings.HasSuffix(result.Pages[1].URL, "/app.js") {
		t.Fatal("actual seed JavaScript was not fetched")
	}
}

func TestCrawlInnerDeadlineIsReportedToCaller(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer target.Close()
	outer, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := Crawl(outer, Config{Seeds: []string{target.URL}, MaxPages: 1, Timeout: 3 * time.Second, CrawlDurationSec: 1})
	if outer.Err() != nil || result.StopReason != "deadline_exceeded" {
		t.Fatalf("inner deadline was lost: outer=%v result=%s", outer.Err(), result.StopReason)
	}
}

func TestKnownFilesCanceledContextProducesNoPhantomProbes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := Config{}
	cfg.Normalize()
	records, extras := fetchKnownFiles(ctx, &http.Client{}, []string{"http://127.0.0.1:1/"}, &cfg, nil)
	if len(records) != 0 || len(extras) != 0 {
		t.Fatalf("unattempted paths were recorded after cancellation: records=%d extras=%d", len(records), len(extras))
	}
}

func TestKnownFileBudgetRespectsParentDeadlineAndCap(t *testing.T) {
	if knownFileDiscoveryBudget(context.Background()) != 30*time.Second {
		t.Fatal("unbounded discovery context must still have a fixed cap")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	budget := knownFileDiscoveryBudget(ctx)
	if budget <= 0 || budget > 100*time.Millisecond {
		t.Fatalf("discovery must reserve the main crawl's time: %s", budget)
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if knownFileDiscoveryBudget(expired) != 0 {
		t.Fatal("expired parent must not receive a new discovery budget")
	}
}
