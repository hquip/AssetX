package veo

import (
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCustomDictionaryModesAndValidation(t *testing.T) {
	entries, err := BuildDictionary("\ufeff# note\r\n/admin/\r\nadmin/\r\ndocs/\r\n{{sub_domain}}/\n", "replace")
	if err != nil || len(entries) != 3 || entries[0] != "admin/" {
		t.Fatalf("dictionary: %v %v", entries, err)
	}
	merged, err := BuildDictionary("custom-one/\nadmin/", "merge")
	if err != nil || len(merged) != len(Dictionary())+1 {
		t.Fatalf("merge: %d %v", len(merged), err)
	}
	for _, bad := range []string{"# empty", "//outside.test/", "https://outside.test/", "../private/", "%2e%2e/private/", "admin/?token=secret"} {
		if _, err := BuildDictionary(bad, "replace"); err == nil {
			t.Errorf("bad dictionary accepted: %s", bad)
		}
	}
}

func TestRecursiveDirectoriesUnlimitedDepthAndUniqueRequests(t *testing.T) {
	var mu sync.Mutex
	requests := map[string]int{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/admin/", "/admin/admin/", "/admin/admin/admin/", "/admin/admin/admin/admin/":
			fmt.Fprint(w, "<title>directory "+r.URL.Path+"</title>")
		case "/robots.txt":
			fmt.Fprint(w, "file, not a directory")
		default:
			fmt.Fprint(w, "missing path "+r.URL.Path) // hierarchical soft 404
		}
	}))
	defer site.Close()
	allow := func(raw string) bool { return strings.HasPrefix(raw, site.URL+"/") }
	report, err := Scan(context.Background(), []string{site.URL}, Config{Concurrency: 3, Dictionary: []string{"admin/", "robots.txt"}, Recursive: true, MaxDepth: 0, AllowURL: allow})
	if err != nil || len(report.Assets) != 5 || report.Layers != 5 {
		t.Fatalf("unlimited recursion: %+v %v", report, err)
	}
	mu.Lock()
	for path, count := range requests {
		if count != 1 {
			t.Errorf("repeated %s %d times", path, count)
		}
		if strings.Contains(path, "robots.txt/") {
			t.Errorf("file recursed: %s", path)
		}
	}
	mu.Unlock()
	report, err = Scan(context.Background(), []string{site.URL}, Config{Dictionary: []string{"admin/"}, Recursive: true, MaxDepth: 1, AllowURL: allow})
	if err != nil || len(report.Assets) != 2 || report.Layers != 2 {
		t.Fatalf("finite depth ignored: %+v %v", report, err)
	}
}

func TestActiveFingerprintsHeadersIcons404AndTaskIsolation(t *testing.T) {
	iconBody := "fixture-icon"
	iconHash := fmt.Sprintf("%x", md5.Sum([]byte(iconBody)))
	var mu sync.Mutex
	calls := map[string]int{}
	var outsideCalls atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideCalls.Add(1) }))
	defer outside.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls[r.URL.Path+"|"+r.Header.Get("X-Probe")]++
		mu.Unlock()
		w.Header().Set("Set-Cookie", "private-fixture-cookie")
		switch r.URL.Path {
		case "/console/":
			fmt.Fprint(w, "veo-path")
		case "/":
			if r.Header.Get("X-Probe") == "yes" {
				w.Header().Set("X-Fingerprint", "veo-header")
			}
			fmt.Fprint(w, "home")
		case "/favicon.ico":
			fmt.Fprint(w, iconBody)
		case "/404test":
			http.Error(w, "veo-404", 404)
		case "/redirect/":
			http.Redirect(w, r, outside.URL, 302)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	rules := fmt.Sprintf(`PathProduct:
  path: /console/
  dsl: ["contains(body, 'veo-path')"]
HeaderProduct:
  header: "X-Probe: yes"
  dsl: ["header('X-Fingerprint', 'veo-header')"]
IconProduct:
  dsl: ["icon('/favicon.ico', '%s')"]
SecondIconProduct:
  dsl: ["icon('/favicon.ico', '%s')"]
MissingProduct:
  dsl: ["contains(body, 'veo-404') && status_code == 404"]
ExternalProduct:
  path: %s
  dsl: ["contains(body, 'external')"]
RedirectProduct:
  path: /redirect/
  dsl: ["contains(body, 'external')"]
`, iconHash, iconHash, outside.URL+"/outside/")
	analyzer, err := NewAnalyzer([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	report, err := analyzer.Probe(context.Background(), []string{site.URL}, Config{Concurrency: 3, AllowURL: func(raw string) bool { return strings.HasPrefix(raw, site.URL+"/") }})
	if err != nil || len(report.Assets) != 2 {
		t.Fatalf("active fingerprint findings: %+v %v", report, err)
	}
	products := map[string]bool{}
	for _, asset := range report.Assets {
		for _, product := range asset.Products {
			products[product] = true
		}
		if strings.Contains(asset.URL, "404test") {
			t.Fatal("invented 404 URL became an asset")
		}
		for key, value := range asset.Raw {
			if strings.Contains(key+value, "private") {
				t.Fatal("cookie leaked")
			}
		}
	}
	for _, product := range []string{"PathProduct", "HeaderProduct", "IconProduct", "SecondIconProduct", "MissingProduct"} {
		if !products[product] {
			t.Errorf("missing %s", product)
		}
	}
	mu.Lock()
	if calls["/favicon.ico|"] != 1 {
		t.Errorf("duplicate icon request: %v", calls)
	}
	mu.Unlock()
	if outsideCalls.Load() != 0 {
		t.Fatal("fingerprint probe escaped scope")
	}
	// Reusing the immutable rules must not reuse the first task's URL/cache.
	_, err = analyzer.Probe(context.Background(), []string{site.URL}, Config{AllowURL: func(raw string) bool { return strings.HasPrefix(raw, site.URL+"/") }})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if calls["/favicon.ico|"] != 2 {
		t.Error("task reused stale icon cache")
	}
	mu.Unlock()
}

func TestActiveFingerprintCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }))
	defer site.Close()
	a, err := NewAnalyzer([]byte("Slow:\n  path: /slow\n  dsl: [\"contains(body, 'never')\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = a.Probe(ctx, []string{site.URL}, Config{AllowURL: func(raw string) bool { return strings.HasPrefix(raw, site.URL+"/") }})
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("active cancellation stalled: %v", err)
	}
}
