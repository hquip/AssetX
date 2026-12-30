package jscrawl

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fixtureWARC(t *testing.T, target, body string) []byte {
	return fixtureWARCStatus(t, target, body, http.StatusOK)
}
func fixtureWARCStatus(t *testing.T, target, body string, status int) []byte {
	t.Helper()
	payload := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: application/javascript\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(body), body)
	record := fmt.Sprintf("WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: %s\r\nContent-Length: %d\r\n\r\n%s", target, len(payload), payload)
	var encoded bytes.Buffer
	gz := gzip.NewWriter(&encoded)
	gz.Write([]byte(record))
	gz.Close()
	return encoded.Bytes()
}
func TestWARCOriginalErrorStatusesRemainAnalyzable(t *testing.T) {
	for _, status := range []int{302, 403, 404, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			logical := "https://example.test/historical.js"
			data := fixtureWARCStatus(t, logical, `fetch('/api/archived/retained')`, status)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusPartialContent)
				w.Write(data)
			}))
			defer srv.Close()
			result := CrawlHistorical(context.Background(), Config{Concurrency: 1, MaxRetries: 0}, []HistoricalSnapshot{{URL: logical, SnapshotURL: srv.URL, Provider: "commoncrawl", Transport: "warc", Length: int64(len(data)), StatusCode: status}})
			if len(result.Pages) != 1 {
				t.Fatalf("wrong pages: %+v", result.Pages)
			}
			page := result.Pages[0]
			if page.Err != "" || page.Status != status || page.ArchiveFetchStatus != 206 || page.ArchiveRetryable {
				t.Fatalf("original status mistaken for fetch failure: %+v", page)
			}
			if len(result.Routes) == 0 {
				t.Fatal("historical intelligence discarded")
			}
			summary := SummarizeArchiveFailures(result.Pages)
			if summary.Successful != 1 || summary.Temporary != 0 || summary.Retryable {
				t.Fatalf("wrong summary: %+v", summary)
			}
		})
	}
}
func TestArchiveProviderFailuresAreClassifiedSeparately(t *testing.T) {
	for _, status := range []int{401, 403, 404, 410, 429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer srv.Close()
			result := CrawlHistorical(context.Background(), Config{Concurrency: 1, MaxRetries: 0}, []HistoricalSnapshot{{URL: "https://example.test/app.js", SnapshotURL: srv.URL, Provider: "urlscan"}})
			page := result.Pages[0]
			want := "temporary"
			if status == 401 || status == 403 {
				want = "permission"
			} else if status == 404 || status == 410 {
				want = "unavailable"
			}
			if page.Err == "" || page.ArchiveFetchStatus != status || ArchiveErrorKind(page) != want || page.ArchiveRetryable != (want == "temporary") {
				t.Fatalf("wrong classification: %+v", page)
			}
			if status == 429 && page.ArchiveRetryAfter == "" {
				t.Fatal("provider retry time missing")
			}
		})
	}
}
func TestCommonCrawlRangeIsDecodedAndAnalyzedAsHistoricalJavaScript(t *testing.T) {
	logical := "https://example.test/app.js"
	data := fixtureWARC(t, logical, `fetch('/api/archived/users?id=7')`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != fmt.Sprintf("bytes=123-%d", 123+len(data)-1) {
			t.Error("incorrect range")
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("target credentials sent to archive")
		}
		w.WriteHeader(206)
		w.Write(data)
	}))
	defer srv.Close()
	result := CrawlHistorical(context.Background(), Config{Concurrency: 1, MaxRetries: 0, Timeout: 0, Headers: map[string]string{"Authorization": "fixture-private"}, Cookie: "private-session"}, []HistoricalSnapshot{{URL: logical, SnapshotURL: srv.URL, Provider: "commoncrawl", Transport: "warc", Offset: 123, Length: int64(len(data)), MIMEType: "application/javascript", Digest: "fixture", StatusCode: 200}})
	if len(result.Pages) != 1 || result.Pages[0].Err != "" || result.Pages[0].Source != "commoncrawl" || result.Pages[0].BodyLen == len(data) {
		t.Fatalf("wrong historical response: %+v", result.Pages)
	}
	if len(result.Routes) == 0 || !strings.Contains(result.Routes[0].Value, "/api/archived/users") {
		t.Fatalf("historical route missing: %+v", result.Routes)
	}
}
func TestWARCOffsetCannotAttributeOtherSiteContent(t *testing.T) {
	data := fixtureWARC(t, "https://outside.test/other.js", `fetch('/api/outside')`)
	if _, _, _, err := decodeWARC(data, 0, "https://example.test/app.js"); err == nil {
		t.Fatal("mismatched WARC URL accepted")
	}
}
func TestZeroRequestTimeoutRemainsUnlimited(t *testing.T) {
	cfg := Config{Timeout: 0}
	cfg.Normalize()
	if cfg.Timeout != 0 || buildClient(&cfg).Timeout != 0 {
		t.Fatal("hidden HTTP timeout imposed")
	}
}
