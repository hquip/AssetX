package veo

import (
	"context"
	"encoding/json"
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

func TestEmbeddedRulesAndConcurrentPassiveAnalysis(t *testing.T) {
	a, err := DefaultAnalyzer()
	if err != nil {
		t.Fatal(err)
	}
	if a.RulesCount() < 500 {
		t.Fatalf("only %d rules loaded", a.RulesCount())
	}
	t.Logf("%d embedded VEO fingerprint rules, %d directory paths", a.RulesCount(), len(Dictionary()))
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			products := a.Analyze("http://fixture.test/", 200, http.Header{}, []byte("<title>Apache ActiveMQ</title>"), "Apache ActiveMQ")
			if !strings.Contains(strings.Join(products, ","), "apache-activemq") {
				t.Errorf("actual bundled rule did not match: %v", products)
			}
		}()
	}
	wg.Wait()
	if len(a.engine.GetMatches()) != 0 {
		t.Fatal("shared engine retained growing history")
	}
	for _, rules := range [][]byte{nil, []byte("bad: [unterminated")} {
		if _, err := NewAnalyzer(rules); err == nil {
			t.Fatal("invalid rule resource accepted")
		}
	}
}

func TestDirectoryDiscoveryScopeSoft404IsolationAndPrivacy(t *testing.T) {
	var redirected atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer outside.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=private-cookie")
		switch r.URL.Path {
		case "/admin/", "/docs/":
			fmt.Fprint(w, "<title>Apache ActiveMQ</title>distinct-page-"+r.URL.Path)
		case "/jump":
			http.Redirect(w, r, outside.URL+"/private", 302)
		case "/error":
			http.Error(w, "temporarily unavailable", 500)
		default:
			fmt.Fprint(w, "<title>missing</title>not found "+r.URL.Path)
		}
	}))
	defer site.Close()
	allow := func(raw string) bool { return strings.HasPrefix(raw, site.URL+"/") }
	var wg sync.WaitGroup
	for _, dictionary := range [][]string{{"admin/", "jump", "absent"}, {"docs/", "error", "absent"}} {
		dict := dictionary
		wg.Add(1)
		go func() {
			defer wg.Done()
			report, err := Scan(context.Background(), []string{site.URL + "/seed?token=private-token", outside.URL}, Config{Dictionary: dict, AllowURL: allow, Concurrency: 3, Fingerprint: true})
			if err != nil || len(report.Assets) != 2 || report.Soft404 != 1 {
				t.Errorf("unexpected directory report: %+v %v", report, err)
				return
			}
			encoded, _ := json.Marshal(report.Assets)
			if strings.Contains(string(encoded), "private-") || strings.Contains(string(encoded), "distinct-page-") {
				t.Errorf("body/cookie/query leaked: %s", encoded)
			}
			for _, asset := range report.Assets {
				if asset.Raw["dedup_key"] != "url" || asset.Source != "veo-dir" {
					t.Errorf("not a URL asset: %+v", asset)
				}
				if strings.HasSuffix(asset.URL, dict[0]) && !strings.Contains(strings.Join(asset.Products, ","), "apache-activemq") {
					t.Errorf("fingerprint missing: %v", asset.Products)
				}
			}
		}()
	}
	wg.Wait()
	if redirected.Load() != 0 {
		t.Fatal("followed redirect or fetched out-of-scope origin")
	}
	if _, err := Scan(context.Background(), []string{site.URL}, Config{}); err == nil {
		t.Fatal("missing scope policy accepted")
	}
}

func TestDirectoryCancellationKeepsPartialResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fast":
			fmt.Fprint(w, "<title>real page</title>")
		case "/slow":
			cancel()
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	start := time.Now()
	report, err := Scan(ctx, []string{site.URL}, Config{Concurrency: 1, Dictionary: []string{"fast", "slow", "unstarted"}, AllowURL: func(raw string) bool { return strings.HasPrefix(raw, site.URL+"/") }})
	if !errors.Is(err, context.Canceled) || len(report.Assets) != 1 || time.Since(start) > time.Second {
		t.Fatalf("cancellation lost results or stalled: %+v %v", report, err)
	}
}
