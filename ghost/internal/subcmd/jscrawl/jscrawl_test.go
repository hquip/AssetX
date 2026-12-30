package jscrawl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	activejscrawl "github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/hae"
)

const cliRemoteRules = `rules:
  - group: Sensitive Information
    rule:
      - name: CLI Token
        loaded: true
        f_regex: '(cli-secret-[A-Za-z0-9]+)'
        s_regex: ''
        format: '{1}'
        color: red
        scope: response body
        engine: dfa
        sensitive: true
`

func setCLIAssetXEnv(t *testing.T, serverURL, token string) {
	t.Helper()
	t.Setenv("ASSETX_URL", serverURL)
	t.Setenv("ASSETX_TOKEN", token)
	t.Setenv("ASSETX_SOURCE", "ghost_cli")
	t.Setenv("ASSETX_RULE_CACHE", filepath.Join(t.TempDir(), "rules.yml"))
	t.Setenv("ASSETX_RULE_SYNC_INTERVAL", "1h")
	t.Setenv("ASSETX_HTTP_TIMEOUT", "2s")
	t.Setenv("ASSETX_MATCH_BATCH", "100")
}

func cliRuleManifest(version string) hae.RuleManifest {
	checksum := fmt.Sprintf("%x", sha256.Sum256([]byte(cliRemoteRules)))
	return hae.RuleManifest{Version: version, Checksum: checksum, ContentChecksum: checksum, Count: 1}
}

func runCLIForTest(t *testing.T, targetURL string) (string, string, error) {
	t.Helper()
	output := filepath.Join(t.TempDir(), "result.json")
	flags := &flags{
		urls: []string{targetURL}, maxDepth: 1, maxPages: 10,
		concurrency: 1, timeoutSec: 2, maxBodyMB: 1,
		sameHostOnly: true, allowExternalJS: true, useAST: true, followRedirects: true,
		outputPath: output, format: "json",
	}
	command := &cobra.Command{}
	command.SetContext(context.Background())
	var stderr bytes.Buffer
	command.SetErr(&stderr)
	err := flags.run(command, nil)
	return output, stderr.String(), err
}

func TestASTFlagDefaultsEnabledAndCanBeDisabled(t *testing.T) {
	cmd := New()
	for _, name := range []string{"depth", "max-pages", "max-body-mb", "max-inline-scripts"} {
		value, err := cmd.Flags().GetInt(name)
		if err != nil || value != 0 {
			t.Fatalf("--%s must default to unlimited: %d %v", name, value, err)
		}
	}
	ast, err := cmd.Flags().GetBool("ast")
	if err != nil {
		t.Fatal(err)
	}
	if !ast || cmd.Flags().Lookup("ast").DefValue != "true" {
		t.Fatalf("--ast should default true: value=%v default=%q", ast, cmd.Flags().Lookup("ast").DefValue)
	}
	allowExternal, err := cmd.Flags().GetBool("allow-external-js")
	if err != nil {
		t.Fatal(err)
	}
	if !allowExternal {
		t.Fatal("--allow-external-js should default true")
	}

	disabled := New()
	if err := disabled.ParseFlags([]string{"--ast=false", "--allow-external-js=false"}); err != nil {
		t.Fatal(err)
	}
	ast, err = disabled.Flags().GetBool("ast")
	if err != nil {
		t.Fatal(err)
	}
	allowExternal, err = disabled.Flags().GetBool("allow-external-js")
	if err != nil {
		t.Fatal(err)
	}
	if ast || allowExternal {
		t.Fatalf("explicit false flags were not honored: ast=%v allow_external_js=%v", ast, allowExternal)
	}

	var help bytes.Buffer
	cmd.SetOut(&help)
	if err := cmd.Help(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(help.String(), "--ast") || !strings.Contains(help.String(), "--ast=false") {
		t.Fatalf("help does not document the AST flag and opt-out:\n%s", help.String())
	}
}

func TestASTFlagControlsCrawlerConfig(t *testing.T) {
	t.Setenv("ASSETX_URL", "")
	t.Setenv("ASSETX_TOKEN", "")
	t.Setenv("ASSETX_SOURCE", "")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("const route = `${API}/orders/${id}`;"))
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<script src="/app.js"></script>`))
		}
	}))
	defer target.Close()

	run := func(name string, extraArgs ...string) activejscrawl.Result {
		t.Helper()
		output := filepath.Join(t.TempDir(), name+".json")
		args := []string{
			"-u", target.URL, "--depth", "1", "--max-pages", "10",
			"--concurrency", "1", "--timeout", "2", "--output", output,
		}
		args = append(args, extraArgs...)
		cmd := New()
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("execute %s: %v", name, err)
		}
		return loadCLIResult(t, output)
	}

	hasASTRoute := func(result activejscrawl.Result) bool {
		for _, endpoint := range result.Endpoints {
			if endpoint == "{var}/orders/{var}" {
				return true
			}
		}
		return false
	}
	if result := run("default"); !hasASTRoute(result) {
		t.Fatalf("default CLI did not enable AST extraction: %+v", result.Endpoints)
	}
	if result := run("disabled", "--ast=false"); hasASTRoute(result) {
		t.Fatalf("--ast=false still emitted an AST-only route: %+v", result.Endpoints)
	}
}

func TestTextSummaryUsesJavaScriptAndRouteContract(t *testing.T) {
	output := filepath.Join(t.TempDir(), "result.txt")
	f := &flags{outputPath: output, format: "text"}
	result := &activejscrawl.Result{
		Seeds: []string{"https://example.com"},
		JavaScript: []*activejscrawl.JavaScriptFile{
			{URL: "https://example.com/runtime.js"},
			{URL: "https://example.com/app.js", IsKey: true, KeyScore: 80},
		},
		Routes: []*activejscrawl.Route{
			{Value: "/api/users"},
		},
		Stats:      activejscrawl.Stats{PagesFetched: 3, EndpointsFound: 4, SecretsFound: 1},
		DurationMS: 25,
	}
	if err := f.emit(result); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	summary := string(data)
	for _, want := range []string{"2 JS (1 key JS)", "1 routes", "4 endpoints", "1 secrets"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("text summary missing %q: %s", want, summary)
		}
	}
}

func loadCLIResult(t *testing.T, output string) activejscrawl.Result {
	t.Helper()
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var result activejscrawl.Result
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode output: %v\n%s", err, data)
	}
	return result
}

func TestCLIHaESyncCrawlAndReportRawMatch(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>cli-secret-ABC123</html>`))
	}))
	defer target.Close()

	reported := make(chan struct {
		Source  string            `json:"source"`
		Matches []hae.ReportMatch `json:"matches"`
	}, 1)
	ingested := make(chan hae.IngestRequest, 1)
	receipts := make(chan hae.IngestRequest, 1)
	assetX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			_ = json.NewEncoder(w).Encode(cliRuleManifest("cli-v1"))
		case "/api/v1/rules/export":
			if r.URL.Query().Get("format") != "hae-yaml" {
				http.Error(w, "bad format", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(cliRemoteRules))
		case "/api/v1/rule-matches":
			var body struct {
				Source  string            `json:"source"`
				Matches []hae.ReportMatch `json:"matches"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			reported <- body
			_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(body.Matches), Total: len(body.Matches)})
		case "/api/v1/ingest":
			var body hae.IngestRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if len(body.Assets) > 0 {
				ingested <- body
			} else {
				receipts <- body
			}
			_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(body.Assets), Total: len(body.Assets), TaskID: 7})
		default:
			http.NotFound(w, r)
		}
	}))
	defer assetX.Close()
	setCLIAssetXEnv(t, assetX.URL, "cli-token")

	output, stderr, err := runCLIForTest(t, target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stderr, "WARN") {
		t.Fatalf("unexpected warning: %s", stderr)
	}
	result := loadCLIResult(t, output)
	if len(result.Pages) != 1 || len(result.Pages[0].HaEMatches) != 1 {
		t.Fatalf("remote HaE rule not present in output: %+v", result.Pages)
	}
	visible := result.Pages[0].HaEMatches[0]
	if !visible.Protected || visible.MatchedValue != "[受保护的匹配值]" {
		t.Fatalf("protected local output leaked raw value: %+v", visible)
	}

	select {
	case body := <-reported:
		if body.Source != "ghost_cli" || len(body.Matches) != 1 {
			t.Fatalf("unexpected report envelope: %+v", body)
		}
		match := body.Matches[0]
		if match.MatchedValue != "cli-secret-ABC123" {
			t.Fatalf("report did not use RawValue: %+v", match)
		}
		if match.URL != target.URL || match.Host != "127.0.0.1" || match.Scope != "response body" {
			t.Fatalf("missing page locator: %+v", match)
		}
		if match.ObservedAt.IsZero() || time.Since(match.ObservedAt) > time.Minute {
			t.Fatalf("invalid observed_at: %v", match.ObservedAt)
		}
		if match.Context["source"] != "ghost_cli" || match.Context["collector"] != "ghost_cli" ||
			match.Metadata["source"] != "ghost_cli" || match.Metadata["collector"] != "ghost_cli" {
			t.Fatalf("missing ghost_cli provenance: context=%+v metadata=%+v", match.Context, match.Metadata)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AssetX did not receive the HaE match report")
	}
	select {
	case body := <-ingested:
		if body.Source != "ghost_cli" || body.Task == nil || body.Task.Node != "ghost-cli" || len(body.Assets) != 1 {
			t.Fatalf("unexpected ingest envelope: %+v", body)
		}
		if body.Assets[0].URL != target.URL || body.Assets[0].Host != "127.0.0.1" || body.Assets[0].BodySize == 0 {
			t.Fatalf("missing crawled asset fields: %+v", body.Assets[0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AssetX did not receive the crawled asset")
	}
	select {
	case body := <-receipts:
		payload, _ := json.Marshal(body.Task)
		if body.Task == nil || body.Task.ExtID == "" || !strings.Contains(string(payload), `"delivery_status":"delivered"`) {
			t.Fatalf("AssetX did not receive confirmed delivery: %s", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AssetX did not receive the final delivery receipt")
	}
}

func TestCLIHaESyncFailureFallsBackToBundledRules(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>Swagger UI</html>`))
	}))
	defer target.Close()

	reports := make(chan []hae.ReportMatch, 1)
	assetX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			http.Error(w, "temporary failure", http.StatusServiceUnavailable)
		case "/api/v1/rule-matches":
			var body struct {
				Matches []hae.ReportMatch `json:"matches"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			reports <- body.Matches
			_ = json.NewEncoder(w).Encode(hae.ReportResult{Inserted: len(body.Matches), Total: len(body.Matches)})
		case "/api/v1/ingest":
			var body hae.IngestRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(body.Assets), Total: len(body.Assets)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer assetX.Close()
	setCLIAssetXEnv(t, assetX.URL, "cli-token")

	output, stderr, err := runCLIForTest(t, target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "WARN HaE rule sync failed") {
		t.Fatalf("missing sync warning: %s", stderr)
	}
	result := loadCLIResult(t, output)
	if len(result.Pages) != 1 || len(result.Pages[0].HaEMatches) == 0 {
		t.Fatalf("bundled rules were not used after sync failure: %+v", result.Pages)
	}
	select {
	case matches := <-reports:
		found := false
		for _, match := range matches {
			if match.Name == "Swagger UI" {
				found = true
			}
		}
		if !found {
			t.Fatalf("bundled match was not reported: %+v", matches)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bundled matches were not reported")
	}
}

func TestCLIHaEReportFailurePreservesOutput(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>cli-secret-REPORTFAIL</html>`))
	}))
	defer target.Close()

	assetX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/rules/manifest":
			_ = json.NewEncoder(w).Encode(cliRuleManifest("cli-v1"))
		case "/api/v1/rules/export":
			_, _ = w.Write([]byte(cliRemoteRules))
		case "/api/v1/rule-matches":
			http.Error(w, "report rejected", http.StatusBadRequest)
		case "/api/v1/ingest":
			var body hae.IngestRequest
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(body.Assets), Total: len(body.Assets)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer assetX.Close()
	setCLIAssetXEnv(t, assetX.URL, "cli-token")

	output, stderr, err := runCLIForTest(t, target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, "WARN HaE match report failed") {
		t.Fatalf("missing report warning: %s", stderr)
	}
	result := loadCLIResult(t, output)
	if len(result.Pages) != 1 || len(result.Pages[0].HaEMatches) != 1 {
		t.Fatalf("local output was lost after report failure: %+v", result)
	}
}

func TestCLIHaEInvalidEnvironmentStopsBeforeCrawl(t *testing.T) {
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("Swagger UI"))
	}))
	defer target.Close()
	t.Setenv("ASSETX_URL", "http://127.0.0.1:3000")
	t.Setenv("ASSETX_TOKEN", "")
	t.Setenv("ASSETX_SOURCE", "ghost_cli")
	t.Setenv("ASSETX_RULE_CACHE", filepath.Join(t.TempDir(), "rules.yml"))

	_, _, err := runCLIForTest(t, target.URL)
	if err == nil || !strings.Contains(err.Error(), "invalid AssetX HaE configuration") {
		t.Fatalf("expected invalid environment error, got %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("crawler ran despite invalid platform configuration: %d requests", requests.Load())
	}
}
