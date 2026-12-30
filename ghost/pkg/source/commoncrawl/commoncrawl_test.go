package commoncrawl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAllHistoricalIndexesAndPagesWithoutFiveHundredCap(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/collinfo.json" {
			w.Write([]byte(`[{"id":"CC-MAIN-2026-01"},{"id":"CC-MAIN-2025-01"},{"id":"CC-MAIN-2024-01"},{"id":"CC-MAIN-2023-01"}]`))
			return
		}
		if r.URL.Query().Get("showNumPages") == "true" {
			w.Write([]byte(`{"pages":2}`))
			return
		}
		if r.URL.Query().Get("limit") != "" {
			t.Error("total cap sent")
		}
		for i := 0; i < 100; i++ {
			row := map[string]string{"url": fmt.Sprintf("https://api.example.test/api/%s/%s/%d", r.URL.Path, r.URL.Query().Get("page"), i), "timestamp": "20260101010101", "mime": "application/json", "status": "200", "digest": fmt.Sprint(i), "filename": "crawl-data/test/warc/test.warc.gz", "offset": "10", "length": "100"}
			b, _ := json.Marshal(row)
			fmt.Fprintln(w, string(b))
		}
		fmt.Fprintln(w, `{"url":"https://example.test.evil/api/outside"}`)
	}))
	defer srv.Close()
	s := New()
	s.endpoint = srv.URL
	s.client.CacheDir = t.TempDir()
	s.client.Interval = 0
	assets, err := s.Search(context.Background(), "example.test")
	if err != nil || len(assets) != 800 {
		t.Fatalf("assets=%d err=%v", len(assets), err)
	}
	for _, a := range assets {
		if a.Raw["warc_offset"] != "10" || strings.Contains(a.URL, ".evil") {
			t.Fatal("provenance/scope lost")
		}
	}
	before := calls.Load()
	if _, err := s.Search(context.Background(), "example.test"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != before {
		t.Fatal("saved pages fetched again")
	}
}
func TestTransientPageFailureRetainsDataAndResumesSavedPages(t *testing.T) {
	var good atomic.Bool
	var pageZero atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collinfo.json" {
			w.Write([]byte(`[{"id":"CC-MAIN-2026-01"}]`))
			return
		}
		if r.URL.Query().Get("showNumPages") == "true" {
			w.Write([]byte(`{"pages":2}`))
			return
		}
		if r.URL.Query().Get("page") == "0" {
			pageZero.Add(1)
			fmt.Fprintln(w, `{"url":"https://example.test/api/first"}`)
			return
		}
		if !good.Load() {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintln(w, `{"url":"https://example.test/api/second"}`)
	}))
	defer srv.Close()
	s := New()
	s.endpoint = srv.URL
	s.client.Interval = 0
	s.client.Retries = 0
	s.client.CacheDir = t.TempDir()
	first, err := s.Search(context.Background(), "example.test")
	if err == nil || len(first) != 1 {
		t.Fatal("failure reported as complete/empty")
	}
	good.Store(true)
	second, err := s.Search(context.Background(), "example.test")
	if err != nil || len(second) != 2 || pageZero.Load() != 1 {
		t.Fatalf("resume failed: %d %d %v", len(second), pageZero.Load(), err)
	}
}
