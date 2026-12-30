package hae

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const remoteRules = `rules:
  - group: Fingerprint
    rule:
      - name: Remote Rule
        loaded: true
        f_regex: '(remote-hit)'
        s_regex: ''
        format: '{1}'
        color: red
        scope: response body
        engine: dfa
        sensitive: true
`

func TestPlatformSyncAndCache(t *testing.T) {
	var exports atomic.Int32
	rawChecksum := checksumBytes([]byte(remoteRules))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			t.Fatalf("missing bearer token")
		}
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			_ = json.NewEncoder(w).Encode(RuleManifest{
				Version: "v1", Checksum: strings.ToUpper(rawChecksum),
				ContentChecksum: "SHA256:" + strings.ToUpper(rawChecksum), Count: 1,
			})
		case "/api/v1/rules/export":
			exports.Add(1)
			_, _ = w.Write([]byte(remoteRules))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cache := filepath.Join(t.TempDir(), "rules.yml")
	engine := New()
	client, err := NewPlatformClient(engine, PlatformConfig{URL: server.URL, Token: "token",
		RuleCache: cache, SyncInterval: time.Hour, HTTPTimeout: time.Second, MatchBatch: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if exports.Load() != 1 {
		t.Fatalf("exports=%d want 1", exports.Load())
	}
	if got := engine.Apply(Message{ResponseBody: "remote-hit"}); len(got) != 1 {
		t.Fatalf("remote rule not active: %+v", got)
	}
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("cache: %v", err)
	}
	if status := client.Status(); status.RuleChecksum != rawChecksum || status.RuleContentChecksum != rawChecksum || status.LastSyncAttempt.IsZero() {
		t.Fatalf("status=%+v", status)
	}
	if err := client.Sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if exports.Load() != 1 {
		t.Fatalf("unchanged manifest downloaded rules again: %d", exports.Load())
	}
}

func TestPlatformSyncAcceptsLegacyCanonicalChecksum(t *testing.T) {
	const canonicalJSON = `{"rules":[{"group":"Fingerprint","rule":[{"name":"Remote Rule","loaded":true,"f_regex":"(remote-hit)","s_regex":"","format":"{1}","color":"red","scope":"response body","engine":"dfa","sensitive":true}]}]}`
	canonicalChecksum := checksumBytes([]byte(canonicalJSON))
	if got, err := canonicalDocumentChecksum([]byte(remoteRules)); err != nil || got != canonicalChecksum {
		t.Fatalf("canonical checksum=%q want %q err=%v", got, canonicalChecksum, err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			_ = json.NewEncoder(w).Encode(RuleManifest{Version: "legacy-v1", Checksum: canonicalChecksum, Count: 1})
		case "/api/v1/rules/export":
			_, _ = w.Write([]byte(remoteRules))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	engine := New()
	client, err := NewPlatformClient(engine, PlatformConfig{URL: server.URL, Token: "token", HTTPTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if got := engine.Apply(Message{ResponseBody: "remote-hit"}); len(got) != 1 {
		t.Fatalf("legacy canonical rule not active: %+v", got)
	}
}

func TestPlatformSyncRejectsChecksumMismatchAndPreservesEngine(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			_ = json.NewEncoder(w).Encode(RuleManifest{
				Version: "bad-v1", Checksum: strings.Repeat("a", 64),
				ContentChecksum: strings.Repeat("b", 64), Count: 1,
			})
		case "/api/v1/rules/export":
			_, _ = w.Write([]byte(remoteRules))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cache := filepath.Join(t.TempDir(), "rules.yml")
	engine := New()
	before := engine.Stats()
	client, err := NewPlatformClient(engine, PlatformConfig{
		URL: server.URL, Token: "token", RuleCache: cache, HTTPTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = client.Sync(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("sync error=%v", err)
	}
	after := engine.Stats()
	if after.Checksum != before.Checksum || after.Version != before.Version {
		t.Fatalf("mismatch replaced active engine: before=%+v after=%+v", before, after)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatalf("mismatch wrote cache: %v", err)
	}
	status := client.Status()
	if status.SyncFailures != 1 || status.LastSyncAttempt.IsZero() || status.NextSyncAttempt.IsZero() || !strings.Contains(status.LastError, "checksum mismatch") {
		t.Fatalf("failure status=%+v", status)
	}
}

func TestPlatformCacheFailurePreservesEngine(t *testing.T) {
	rawChecksum := checksumBytes([]byte(remoteRules))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			_ = json.NewEncoder(w).Encode(RuleManifest{Version: "cache-v1", Checksum: rawChecksum, ContentChecksum: rawChecksum, Count: 1})
		case "/api/v1/rules/export":
			_, _ = w.Write([]byte(remoteRules))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	engine := New()
	before := engine.Stats()
	client, err := NewPlatformClient(engine, PlatformConfig{
		URL: server.URL, Token: "token", RuleCache: t.TempDir(), HTTPTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(context.Background(), false); err == nil {
		t.Fatal("expected cache destination error")
	}
	after := engine.Stats()
	if after.Checksum != before.Checksum || after.Version != before.Version {
		t.Fatalf("cache failure replaced active engine: before=%+v after=%+v", before, after)
	}
}

func TestPlatformCacheCanBeAtomicallyOverwritten(t *testing.T) {
	var rules atomic.Value
	rules.Store(remoteRules)
	var version atomic.Value
	version.Store("v1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := rules.Load().(string)
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			checksum := checksumBytes([]byte(content))
			_ = json.NewEncoder(w).Encode(RuleManifest{Version: version.Load().(string), Checksum: checksum, ContentChecksum: checksum, Count: 1})
		case "/api/v1/rules/export":
			_, _ = w.Write([]byte(content))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cache := filepath.Join(t.TempDir(), "rules.yml")
	engine := New()
	client, err := NewPlatformClient(engine, PlatformConfig{URL: server.URL, Token: "token", RuleCache: cache, HTTPTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Sync(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	updatedRules := strings.ReplaceAll(remoteRules, "remote-hit", "remote-new")
	rules.Store(updatedRules)
	version.Store("v2")
	if err := client.Sync(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	cached, err := os.ReadFile(cache)
	if err != nil || string(cached) != updatedRules {
		t.Fatalf("cache=%q err=%v", cached, err)
	}
	if got := engine.Apply(Message{ResponseBody: "remote-new"}); len(got) != 1 {
		t.Fatalf("updated engine not active: %+v", got)
	}
}

func TestPlatformSyncFailureBackoffAndForceBypass(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/rule-matches" {
			_ = json.NewEncoder(w).Encode(ReportResult{Inserted: 1, Total: 1})
			return
		}
		calls.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client, err := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "token", HTTPTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SyncIfDue(context.Background()); err == nil {
		t.Fatal("expected initial sync failure")
	}
	if err := client.SyncIfDue(context.Background()); err != nil {
		t.Fatalf("backed-off sync should be skipped: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("backoff manifest calls=%d want 1", calls.Load())
	}
	if err := client.Sync(context.Background(), true); err == nil {
		t.Fatal("expected forced sync failure")
	}
	if calls.Load() != 2 {
		t.Fatalf("force did not bypass backoff: calls=%d", calls.Load())
	}
	status := client.Status()
	if status.SyncFailures != 2 || status.NextSyncAttempt.IsZero() || status.LastSyncAttempt.IsZero() {
		t.Fatalf("backoff status=%+v", status)
	}
	if _, err := client.Report(context.Background(), []ReportMatch{{RuleKey: "rule", MatchedValue: "hit"}}); err != nil {
		t.Fatal(err)
	}
	if afterReport := client.Status(); afterReport.LastError == "" || afterReport.SyncFailures != 2 {
		t.Fatalf("successful report hid sync failure: %+v", afterReport)
	}
}

func TestNormalizeSHA256Strict(t *testing.T) {
	want := strings.Repeat("ab", sha256.Size)
	for _, value := range []string{want, strings.ToUpper(want), "sha256:" + want, "SHA256:" + strings.ToUpper(want)} {
		got, err := normalizeSHA256(value)
		if err != nil || got != want {
			t.Fatalf("normalize %q=%q err=%v", value, got, err)
		}
	}
	for _, value := range []string{"", "sum-v1", strings.Repeat("a", 63), strings.Repeat("g", 64), "md5:" + want} {
		if _, err := normalizeSHA256(value); err == nil {
			t.Fatalf("accepted invalid checksum %q", value)
		}
	}
}

func TestPlatformReportBatchesAndRetries(t *testing.T) {
	var calls atomic.Int32
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/rule-matches" {
			http.NotFound(w, r)
			return
		}
		call := calls.Add(1)
		if call == 1 {
			http.Error(w, "retry", http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Source  string        `json:"source"`
			Matches []ReportMatch `json:"matches"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Source != "ghost" {
			t.Fatalf("source=%q", body.Source)
		}
		n := len(body.Matches)
		received.Add(int32(n))
		_ = json.NewEncoder(w).Encode(ReportResult{Inserted: n, Total: n})
	}))
	defer server.Close()

	client, _ := NewPlatformClient(New(), PlatformConfig{URL: server.URL, Token: "token", Source: "ghost",
		HTTPTimeout: time.Second, MatchBatch: 2})
	matches := []ReportMatch{{Group: "g", Name: "a", Host: "a.test", MatchedValue: "1"},
		{Group: "g", Name: "b", Host: "a.test", MatchedValue: "2"},
		{Group: "g", Name: "c", Host: "a.test", MatchedValue: "3"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := client.Report(ctx, matches)
	if err != nil {
		t.Fatal(err)
	}
	if result.Inserted != 3 || received.Load() != 3 || calls.Load() != 3 {
		t.Fatalf("result=%+v received=%d calls=%d", result, received.Load(), calls.Load())
	}
}

func TestPlatformConfigRequiresURLAndToken(t *testing.T) {
	t.Setenv("ASSETX_URL", "http://127.0.0.1:3000")
	t.Setenv("ASSETX_TOKEN", "")
	t.Setenv("ASSETX_SOURCE", "")
	if _, err := PlatformConfigFromEnv(); err == nil {
		t.Fatal("expected partial configuration error")
	}
}

func TestPlatformConfigValidatesSource(t *testing.T) {
	t.Setenv("ASSETX_URL", "http://127.0.0.1:3000")
	t.Setenv("ASSETX_TOKEN", "token")
	for _, invalid := range []string{"bad source", "source/child", strings.Repeat("a", 65)} {
		t.Run(invalid, func(t *testing.T) {
			t.Setenv("ASSETX_SOURCE", invalid)
			if _, err := PlatformConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "ASSETX_SOURCE") {
				t.Fatalf("source=%q error=%v", invalid, err)
			}
		})
	}
	t.Setenv("ASSETX_SOURCE", "Ghost.Node-1")
	cfg, err := PlatformConfigFromEnv()
	if err != nil || cfg.Source != "ghost.node-1" {
		t.Fatalf("valid source cfg=%+v err=%v", cfg, err)
	}
}
