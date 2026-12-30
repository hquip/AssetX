package jscrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestZeroLimitsFollowEntireGraphAndKeepLargeBodies(t *testing.T) {
	const total = 2055 // Exceeds both former API cap 2000 and default 200.
	var hits atomic.Int64
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/javascript")
		index, _ := strconv.Atoi(strings.Trim(strings.TrimSuffix(r.URL.Path, ".js"), "/"))
		if index+1 < total {
			fmt.Fprintf(w, "import './%d.js';", index+1)
		}
		if index == total-1 {
			fmt.Fprint(w, strings.Repeat(" ", 5*1024*1024+1)+`fetch('/api/beyond-old-body-limit')`)
		}
	}))
	defer site.Close()
	result := Crawl(context.Background(), Config{Seeds: []string{site.URL + "/0.js"}, SameHostOnly: true, Concurrency: 2})
	if len(result.Pages) != total || hits.Load() != total {
		t.Fatalf("truncated graph: pages=%d requests=%d", len(result.Pages), hits.Load())
	}
	found := false
	for _, endpoint := range result.Endpoints {
		found = found || strings.Contains(endpoint, "beyond-old-body-limit")
	}
	if !found {
		t.Fatal("endpoint after old 5MB boundary missing")
	}
}

func TestZeroInlineLimitAndExplicitPositiveLimits(t *testing.T) {
	var html strings.Builder
	html.WriteString("<html><head>")
	for index := 0; index < 600; index++ {
		fmt.Fprintf(&html, "<script>fetch('/api/inline%d')</script>", index)
	}
	html.WriteString("</head></html>")
	cfg := Config{}
	cfg.Normalize()
	if cfg.MaxDepth != 0 || cfg.MaxPages != 0 || cfg.MaxBodyBytes != 0 || cfg.MaxInlineScripts != 0 {
		t.Fatalf("zero changed to a finite limit: %+v", cfg)
	}
	c := newCrawler(&cfg)
	if got := len(c.scanInlineScripts(&Page{URL: "https://example.test/"}, html.String())); got != 600 {
		t.Fatalf("unlimited inline scripts truncated: %d", got)
	}
	cfg.MaxInlineScripts = 550
	cfg.Normalize()
	if got := len(newCrawler(&cfg).scanInlineScripts(&Page{URL: "https://example.test/"}, html.String())); got != 550 {
		t.Fatalf("explicit inline limit changed: %d", got)
	}
	if got, err := readCrawlBody(strings.NewReader("abcdef"), 3); err != nil || string(got) != "abc" {
		t.Fatalf("explicit body limit failed: %q %v", got, err)
	}
}

func TestPositivePageAndDepthLimitsRemainEffective(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		index, _ := strconv.Atoi(strings.Trim(strings.TrimSuffix(r.URL.Path, ".js"), "/"))
		fmt.Fprintf(w, "import './%d.js';", index+1)
	}))
	defer site.Close()
	for _, item := range []struct {
		cfg  Config
		want int
	}{
		{Config{MaxDepth: 3}, 4},
		{Config{MaxPages: 7}, 7},
	} {
		item.cfg.Seeds = []string{site.URL + "/0.js"}
		item.cfg.SameHostOnly = true
		result := Crawl(context.Background(), item.cfg)
		if len(result.Pages) != item.want {
			t.Fatalf("explicit cap failed: %+v pages=%d", item.cfg, len(result.Pages))
		}
	}
}

func TestUnlimitedBodiesAreNotSilentlySkippedByAST(t *testing.T) {
	code := strings.Repeat(" ", 10*1024*1024+1) + "fetch(`/users/${id}`);"
	found := false
	for _, match := range extractEndpointsAST(code) {
		found = found || strings.Contains(match.Value, "/users/{var}")
	}
	if !found {
		t.Fatal("AST silently skipped body larger than 10MB")
	}
}
