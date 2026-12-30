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

func TestFallbackBodySniffStopsWrongMIMEResources(t *testing.T) {
	for _, mime := range []string{"text/plain", "application/javascript", "application/octet-stream"} {
		t.Run(mime, func(t *testing.T) {
			var calls atomic.Int32
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", mime)
				fmt.Fprint(w, `<!doctype html><html><script src="js/app.js"></script><link rel="stylesheet" href="styles/app.css"></html>`)
			}))
			defer site.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			res := Crawl(ctx, Config{Seeds: []string{site.URL + "/"}, Concurrency: 2, SameHostOnly: true})
			if ctx.Err() != nil || calls.Load() != 3 {
				t.Fatalf("fallback calls=%d stop=%s", calls.Load(), res.StopReason)
			}
			for _, page := range res.Pages {
				if strings.HasSuffix(page.URL, ".js") && page.CrawlStopReason != "html_instead_of_resource" {
					t.Fatalf("wrong classification %+v", page)
				}
			}
		})
	}
}

func TestNonperiodicDirectoryExpansionAndUnlimitedValidPaths(t *testing.T) {
	if !RecursivePath("https://a.test/webclient/styles/js/styles/styles/js/js/styles/js/app.js") {
		t.Fatal("missed production nonperiodic cycle")
	}
	if RecursivePath("https://a.test/a/b/c/d/e/f/g/h/i/j/k/l/page.js") {
		t.Fatal("normal unlimited-depth path rejected")
	}
}

func TestJSResourceModeRetainsAnchorsAsEvidenceAndFollowsScripts(t *testing.T) {
	var articles atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/article/") {
			articles.Add(1)
		}
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch('/api/useful')`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><script src="/app.js"></script><a href="/article/1.html">news</a></html>`)
	}))
	defer site.Close()
	follow := false
	res := Crawl(context.Background(), Config{Seeds: []string{site.URL + "/"}, Concurrency: 2, SameHostOnly: true, FollowDocumentLinks: &follow})
	if articles.Load() != 0 || len(res.Pages) != 2 {
		t.Fatalf("unexpected document traversal: articles=%d pages=%d", articles.Load(), len(res.Pages))
	}
	if !strings.Contains(strings.Join(res.Pages[0].References, " "), "/article/") {
		t.Fatal("navigation evidence discarded")
	}
	if !strings.Contains(strings.Join(res.Endpoints, " "), "/api/useful") {
		t.Fatal("JS endpoint lost")
	}
}

func TestResumeSharesAnalysisWithoutLosingPerPageEvidence(t *testing.T) {
	pool := &ResumeCompactor{}
	a := PageCheckpoint{Page: &Page{URL: "https://a.test/one", Status: 200, Matches: []*Match{{Type: "endpoint", Rule: "fetch", Value: "/api/shared"}, {Type: "endpoint", Rule: "fetch", Value: "/api/one"}}}}
	b := PageCheckpoint{Page: &Page{URL: "https://a.test/two", Status: 200, Matches: []*Match{{Type: "endpoint", Rule: "fetch", Value: "/api/shared"}, {Type: "endpoint", Rule: "fetch", Value: "/api/two"}}}}
	pool.Compact(&a)
	pool.Compact(&b)
	if a.Page.Matches[0] != b.Page.Matches[0] {
		t.Fatal("identical analysis still duplicated in memory")
	}
	if len(a.Page.Matches) != 2 || len(b.Page.Matches) != 2 || a.Page.Matches[1].Value != "/api/one" || b.Page.Matches[1].Value != "/api/two" {
		t.Fatal("unique findings lost")
	}
}

func TestResourceResumeKeepsUniqueSecretsRelativeContextsAndAliases(t *testing.T) {
	compact := &ResourceResumeCompactor{}
	makePage := func(address string) PageCheckpoint {
		return PageCheckpoint{Page: &Page{URL: address, Status: 200, ContentType: "text/html", Matches: []*Match{{Type: "endpoint", Rule: "fetch", Value: "/api/shared"}, {Type: "endpoint", Rule: "fetch", Value: "relative/api"}, {Type: "secret", Rule: "fixture", Value: "mask***mask"}}}}
	}
	a, b, c := makePage("https://a.test/article/1.html"), makePage("https://a.test/article/2.html"), makePage("https://a.test/other/1.html")
	compact.Compact(&a)
	compact.Compact(&b)
	compact.Compact(&c)
	if len(a.Page.Matches) != 3 || len(b.Page.Matches) != 1 || b.Page.Matches[0].Type != "secret" {
		t.Fatal("duplicate public analysis or credential preservation incorrect")
	}
	if len(b.Page.SharedAnalysisSources) != 1 || b.Page.SharedAnalysisSources[0] != a.Page.URL {
		t.Fatal("canonical source link missing")
	}
	if len(c.Page.Matches) != 2 || c.Page.Matches[0].Value != "relative/api" {
		t.Fatal("relative endpoint resolved against another directory was lost")
	}
}
