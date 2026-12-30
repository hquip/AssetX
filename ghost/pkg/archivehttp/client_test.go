package archivehttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentRequestsReuseValidatedDiskPage(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.Write([]byte(`{"ok":true}`)) }))
	defer srv.Close()
	client := New()
	client.CacheDir = t.TempDir()
	client.Interval = 0
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := client.Get(context.Background(), srv.URL, nil, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate calls: %d", calls.Load())
	}
	second := New()
	second.CacheDir = client.CacheDir
	second.Interval = 0
	if _, err := second.Get(context.Background(), srv.URL, nil, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("restart failed to reuse cache")
	}
}
func TestQuotaResponseBacksOffWithoutPretendingEmpty(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	c := New()
	c.CacheDir = t.TempDir()
	c.Interval = 0
	for i := 0; i < 2; i++ {
		_, err := c.Get(context.Background(), srv.URL, nil, nil)
		var status *StatusError
		if !errors.As(err, &status) || status.Status != 429 || status.RetryAt.Before(time.Now()) {
			t.Fatalf("quota not propagated: %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("request ignored provider cooldown")
	}
}
func TestRangeCannotDownloadEntireWARCFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); w.Write(make([]byte, 2048)) }))
	defer srv.Close()
	c := New()
	c.Interval = 0
	c.CacheDir = t.TempDir()
	_, err := c.Get(context.Background(), srv.URL, http.Header{"Range": []string{"bytes=10-19"}}, nil)
	if err == nil {
		t.Fatal("ignored range accepted")
	}
}
func TestRequestCredentialsAreNotForwardedToOtherOrigin(t *testing.T) {
	received := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Get("API-Key")
		w.Write([]byte("ok"))
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost"+target.URL[len("http://127.0.0.1"):], 302)
	}))
	defer source.Close()
	c := New()
	c.CacheDir = t.TempDir()
	c.Interval = 0
	if _, err := c.Get(context.Background(), source.URL, http.Header{"Api-Key": []string{"fixture-credential"}}, nil); err != nil {
		t.Fatal(err)
	}
	if key := <-received; key != "" {
		t.Fatal("credentials leaked across archive origin")
	}
}
