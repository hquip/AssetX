package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/runner"
)

func TestActiveNetworkCtxUsesRunnerPolicyAndRequestProxy(t *testing.T) {
	s := &server{cfg: &config.Config{Runner: config.RunnerConfig{
		Proxy:      "http://global.invalid:8080",
		NoProxy:    "internal.example",
		DNSServers: []string{"1.1.1.1:53"},
	}}}
	r := httptest.NewRequest("POST", "/api/active/httpx", nil)
	ctx, cancel := s.activeNetworkCtx(r, 1, "socks5://request.invalid:1080")
	defer cancel()
	cfg, ok := netx.ConfigFromContext(ctx)
	if !ok {
		t.Fatal("network policy missing from context")
	}
	if cfg.Proxy != "socks5://request.invalid:1080" || cfg.NoProxy != "internal.example" || len(cfg.DNSServers) != 1 {
		t.Fatalf("unexpected network policy: %+v", cfg)
	}
}

func TestRelationsEndpointBuildsScopedGraph(t *testing.T) {
	s := &server{store: newRunStore(10)}
	e := &runEntry{ID: "run-1", Target: "example.com", Assets: []*models.Asset{
		{Domain: "example.com", Host: "api.example.com", IP: "203.0.113.10", ASN: "13335", Source: "httpx"},
		{Domain: "example.com", Host: "example.com", Source: "dnsrecord", Tags: []string{"auto-active", "dns-record"}, Raw: map[string]string{
			"type": "TXT", "value": "verify=one", "dedup_key": "dnsrecord|example.com|txt|verify=one",
		}},
	}}
	s.store.put(e)
	r := httptest.NewRequest("GET", "/api/relations?id=run-1&root=example.com", nil)
	w := httptest.NewRecorder()
	s.handleRelations(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got relationsResp
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Stats["nodes"] < 4 || got.Stats["edges"] < 3 {
		t.Fatalf("graph too small: nodes=%d edges=%d", got.Stats["nodes"], got.Stats["edges"])
	}
}

func TestStagesEndpointMergesLiveEvents(t *testing.T) {
	s := &server{store: newRunStore(10)}
	e := &runEntry{
		ID:     "run-events",
		Status: "running",
		Events: []runner.SourceEvent{
			{Source: "httpx[batch]", Phase: "start"},
			{Source: "httpx[batch]", Phase: "done", Count: 2, Dur: 1250 * time.Millisecond},
			{Source: "dnsrecord[example.com]", Phase: "start"},
			{Source: "dnsrecord[example.com]", Phase: "done", Err: "resolver timeout", Retryable: true},
		},
	}
	s.store.put(e)

	r := httptest.NewRequest("GET", "/api/stages?id=run-events", nil)
	w := httptest.NewRecorder()
	s.handleStages(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got struct {
		Status string            `json:"status"`
		Stages []stageStatusView `json:"stages"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "running" || len(got.Stages) != 2 {
		t.Fatalf("unexpected response: %+v", got)
	}
	byKey := make(map[string]stageStatusView, len(got.Stages))
	for _, stage := range got.Stages {
		byKey[stageViewKey(stage.Stage, stage.Target)] = stage
	}
	httpx := byKey[stageViewKey("httpx", "batch")]
	if httpx.Status != "success" || httpx.Count != 2 || httpx.DurationMS != 1250 {
		t.Fatalf("unexpected httpx stage: %+v", httpx)
	}
	dns := byKey[stageViewKey("dnsrecord", "example.com")]
	if dns.Status != "error" || dns.Error != "resolver timeout" || !dns.Retryable {
		t.Fatalf("unexpected dns stage: %+v", dns)
	}
}

func TestStagesEndpointReadsCheckpointState(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	if err := core.SaveTaskCheckpoint("run-checkpoint", map[string]any{"target": "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := core.UpdateTaskCheckpointStage("run-checkpoint", "active:webmeta:batch", core.CheckpointSourceState{
		Status: "empty", Target: "batch", Fingerprint: "fp-1", Count: 0,
	}, nil); err != nil {
		t.Fatal(err)
	}

	s := &server{store: newRunStore(10), dbReady: true}
	s.store.put(&runEntry{ID: "run-checkpoint", Status: "done"})
	r := httptest.NewRequest("GET", "/api/stages?id=run-checkpoint", nil)
	w := httptest.NewRecorder()
	s.handleStages(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got struct {
		Stages []stageStatusView `json:"stages"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Stages) != 1 || got.Stages[0].Stage != "webmeta" || got.Stages[0].Status != "empty" || got.Stages[0].Fingerprint != "fp-1" {
		t.Fatalf("checkpoint stage not returned: %+v", got.Stages)
	}
}

func TestRetryStageRejectsActiveOrConcurrentRetry(t *testing.T) {
	tests := []struct {
		name     string
		status   string
		retrying bool
	}{
		{name: "active run", status: "running"},
		{name: "another retry", status: "done", retrying: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &server{store: newRunStore(10)}
			s.store.put(&runEntry{ID: "run-retry", Status: tc.status, retrying: tc.retrying})
			r := httptest.NewRequest("POST", "/api/retry_stage?id=run-retry&stage=httpx", nil)
			w := httptest.NewRecorder()
			s.handleRetryStage(w, r)
			if w.Code != 409 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
