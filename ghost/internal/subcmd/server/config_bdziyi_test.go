package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/config"
)

func TestBDZiyiQuickConfigRoundTrip(t *testing.T) {
	cfg := &config.Config{
		Runner:  config.RunnerConfig{EnabledSources: []string{"ct_log", "bdziyi_ze"}, MaxConcurrency: 10, Timeout: 45},
		Engines: map[string]config.EngineConfig{},
		Sources: map[string]any{
			"bdziyi_ze":  map[string]any{"cookie": "session=old", "max_pages": 5, "page_size": 200},
			"bdziyi_icp": map[string]any{"enabled": false, "max_wait_sec": 60},
			"aiqicha":    map[string]any{"cookie": "unrelated-cookie"},
		},
		Extra: map[string]any{},
	}
	srv := &server{cfg: cfg, cfgPath: filepath.Join(t.TempDir(), "config.yaml")}
	if err := cfg.SaveToFile(srv.cfgPath); err != nil {
		t.Fatal(err)
	}
	get := func() webConfigResponse {
		t.Helper()
		w := httptest.NewRecorder()
		srv.handleConfig(w, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		if strings.Contains(w.Body.String(), "session=old") || strings.Contains(w.Body.String(), "session=new") || strings.Contains(w.Body.String(), "unrelated-cookie") {
			t.Fatal("configuration response exposed a credential")
		}
		var out webConfigResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	post := func(req webConfigUpdate, status int) {
		t.Helper()
		data, _ := json.Marshal(req)
		w := httptest.NewRecorder()
		srv.handleConfig(w, httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(data)))
		if w.Code != status {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	}
	view := get()
	if !view.Engines["bdziyi"].HasCookie {
		t.Fatal("existing credential not reflected by the single editor")
	}
	for _, name := range bdziyiSources {
		if _, exists := view.Engines[name]; exists {
			t.Fatal("duplicate BDZiyi credential editor")
		}
	}
	if len(view.EngineCategories) == 0 || !reflect.DeepEqual(view.EngineCategories[0].Engines, []string{"bdziyi"}) {
		t.Fatal("BDZiyi quick configuration group missing")
	}
	request := webConfigUpdate{Runner: view.Runner, SourcesYAML: view.SourcesYAML, ExtraYAML: view.ExtraYAML,
		Engines: map[string]webConfigEngineUpdate{
			"bdziyi": {Cookie: "Cookie: session=new"},
		},
	}
	post(request, 200)
	reloaded, err := config.LoadFromFile(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range bdziyiSources {
		if reloaded.GetSourceConfig(name)["cookie"] != "session=new" {
			t.Fatalf("shared Cookie not saved for %s", name)
		}
		local, _ := reloaded.Sources[name].(map[string]any)
		if _, duplicated := local["cookie"]; duplicated {
			t.Fatal("Cookie stored more than once")
		}
	}
	if !reflect.DeepEqual(reloaded.Runner.EnabledSources, []string{"ct_log", "bdziyi_ze"}) || bdziyiICPEnabled(reloaded.GetSourceConfig("bdziyi_icp")) {
		t.Fatal("editing the shared Cookie changed collection mode selection")
	}
	stored, err := os.ReadFile(srv.cfgPath)
	if err != nil || strings.Count(string(stored), "session=new") != 1 {
		t.Fatal("shared Cookie must be persisted exactly once")
	}
	resolved := srv.buildRunnerConfig(bdziyiSources, 45).SourceConfigs
	for _, name := range bdziyiSources {
		if resolved[name].(map[string]any)["cookie"] != "session=new" {
			t.Fatal("server runner did not resolve the shared credential")
		}
	}
	if reloaded.GetSourceConfig("bdziyi_ze")["max_pages"] != 5 || reloaded.GetSourceConfig("bdziyi_ze")["page_size"] != 200 || reloaded.GetSourceConfig("aiqicha")["cookie"] != "unrelated-cookie" {
		t.Fatal("existing paging or another source's Cookie changed")
	}
	view = get()
	request = webConfigUpdate{Runner: view.Runner, SourcesYAML: view.SourcesYAML, ExtraYAML: view.ExtraYAML,
		Engines: map[string]webConfigEngineUpdate{"bdziyi": {Cookie: configSecretPlaceholder}},
	}
	post(request, 200)
	if srv.configSnapshot().GetSourceConfig("bdziyi_ze")["cookie"] != "session=new" {
		t.Fatal("blank or placeholder replaced real Cookie")
	}
	view = get()
	request = webConfigUpdate{Runner: view.Runner, SourcesYAML: view.SourcesYAML, ExtraYAML: view.ExtraYAML,
		Engines: map[string]webConfigEngineUpdate{"bdziyi": {ClearCookie: true}},
	}
	post(request, 200)
	for _, name := range bdziyiSources {
		if srv.configSnapshot().GetSourceConfig(name)["cookie"] != "" {
			t.Fatalf("clear did not remove %s Cookie", name)
		}
	}
	if !containsString(srv.configSnapshot().Runner.EnabledSources, "bdziyi_ze") {
		t.Fatal("clearing Cookie changed source selection")
	}
}

func TestBDZiyiQuickConfigRejectsConflictsAndPreservesBlank(t *testing.T) {
	sources := map[string]any{"bdziyi_ze": map[string]any{"cookie": "session=kept"}}
	for _, updates := range []map[string]webConfigEngineUpdate{
		{"bdziyi_ze": {Cookie: "a=1"}, "bdziyi_fofa": {Cookie: "b=2"}},
		{"bdziyi_ze": {Cookie: "a=1", ClearCookie: true}},
		{"bdziyi_ze": {Cookie: "a=1\r\nX-Other: value"}},
	} {
		if applyBDZiyiCookieUpdates(sources, updates) == nil {
			t.Fatal("invalid credentials accepted")
		}
		if sources["bdziyi_ze"].(map[string]any)["cookie"] != "session=kept" {
			t.Fatal("rejected update changed existing Cookie")
		}
	}
	if err := applyBDZiyiCookieUpdates(sources, map[string]webConfigEngineUpdate{"bdziyi_ze": {}}); err != nil {
		t.Fatal(err)
	}
	if sources["bdziyi_ze"].(map[string]any)["cookie"] != "session=kept" {
		t.Fatal("blank removed existing Cookie")
	}
}

func containsString(list []string, item string) bool {
	for _, value := range list {
		if value == item {
			return true
		}
	}
	return false
}
