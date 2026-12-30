package httpx

import (
	"context"
	"crypto/md5"
	"fmt"
	"github.com/hquip/agent_ai/pkg/active/veo"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVEOReusesProbeResponseAndCanBeDisabled(t *testing.T) {
	var calls atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Server", "nginx")
		fmt.Fprint(w, "<title>Apache ActiveMQ</title>")
	}))
	defer site.Close()
	results := New(Config{}).Run(context.Background(), []string{site.URL}, nil)
	if len(results) != 1 || calls.Load() != 1 {
		t.Fatalf("VEO fetched again: %d", calls.Load())
	}
	if !strings.Contains(strings.Join(results[0].Tech, ","), "apache-activemq") || !strings.Contains(strings.ToLower(strings.Join(results[0].Tech, ",")), "nginx") {
		t.Fatalf("did not merge existing fingerprints: %v", results[0].Tech)
	}
	if results[0].Raw()["veo_products"] == "" {
		t.Fatal("VEO provenance missing")
	}
	off := false
	results = New(Config{VEOFingerprint: &off}).Run(context.Background(), []string{site.URL}, nil)
	if len(results[0].VEOProducts) != 0 || calls.Load() != 2 {
		t.Fatal("disable option ignored")
	}
}

func TestVEOFaviconReusesExistingDownload(t *testing.T) {
	var calls atomic.Int32
	icon := []byte("favicon fixture")
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/favicon.ico" {
			_, _ = w.Write(icon)
			return
		}
		fmt.Fprint(w, "home")
	}))
	defer site.Close()
	rules := fmt.Sprintf("IconProduct:\n  dsl: [\"icon('/favicon.ico', '%x')\"]\n", md5.Sum(icon))
	a, err := veo.NewAnalyzer([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	p := New(Config{FetchFavicon: true})
	p.veo = a
	results := p.Run(context.Background(), []string{site.URL}, nil)
	if calls.Load() != 2 || len(results) != 1 || results[0].FaviconHash == "" || !strings.Contains(strings.Join(results[0].VEOProducts, ","), "IconProduct") {
		t.Fatalf("favicon reuse: calls=%d results=%+v", calls.Load(), results)
	}
}
