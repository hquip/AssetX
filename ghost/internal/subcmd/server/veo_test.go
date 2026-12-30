package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
)

func TestVEOScopeKeepsDelegatedBoundaryAndExclusions(t *testing.T) {
	policy := veoScopePolicy([]string{"service.example.test"}, []core.ProjectScope{{ScopeType: "root_domain", Value: "service.example.test"}, {ScopeType: "exclude", Value: "private.service.example.test"}}, true)
	for _, raw := range []string{"https://service.example.test/admin/", "https://app.service.example.test/docs/"} {
		if !policy(raw) {
			t.Errorf("valid scope rejected: %s", raw)
		}
	}
	for _, raw := range []string{"https://example.test/", "https://notservice.example.test/", "https://private.service.example.test/", "https://child.private.service.example.test/", "https://user:pass@service.example.test/", "file:///tmp/fixture"} {
		if policy(raw) {
			t.Errorf("outside scope allowed: %s", raw)
		}
	}
}

func TestVEOExtendedCollectionSavesMergedFingerprintsCustomRecursiveURLsAndDelivery(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	var mu sync.Mutex
	var delivered []hae.IngestRequest
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload hae.IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			http.Error(w, "invalid", 400)
			return
		}
		mu.Lock()
		delivered = append(delivered, payload)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(payload.Assets), Total: len(payload.Assets), TaskID: 98})
	}))
	defer receiver.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, "<title>Apache ActiveMQ</title>")
		case "/nacos":
			fmt.Fprint(w, "<title>Nacos</title>")
		case "/admin/", "/admin/users/":
			fmt.Fprint(w, "<title>directory "+r.URL.Path+"</title>")
		case "/404test":
			http.Error(w, "Error 404--Not Found", 404)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "fixture")
	srv.cfg = &config.Config{}
	srv.sources = map[string]source.Source{}
	srv.store = newRunStore(5)
	srv.portscanJobs = map[string]*portscanJob{}
	payload, _ := json.Marshal(map[string]any{"target": site.URL, "sources": []string{"test-nonexistent-source"}, "veo_active": true,
		"veo_dir": true, "veo_recursive": true, "veo_depth": 0, "veo_dict_mode": "replace", "veo_wordlist": "admin/\nusers/",
		"auto_js": false, "active": false, "probe": false, "timeout": 12, "concurrency": 4})
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(payload)))
	if response.Code != 202 {
		t.Fatalf("start: %d %s", response.Code, response.Body.String())
	}
	var started struct {
		ID    string `json:"id"`
		Probe bool   `json:"probe"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &started)
	if !started.Probe {
		t.Fatal("extended stages did not enable probe")
	}
	var sessionID int
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		entry, _ := srv.store.get(started.ID)
		entry.mu.Lock()
		ready := entry.AssetXIngest != nil
		sessionID = entry.DBID
		status, message := entry.Status, entry.ErrMsg
		entry.mu.Unlock()
		if ready {
			if status != "done" {
				t.Fatalf("extended run failed: %s %s", status, message)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	assets, err := core.LoadSession(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	byURL := map[string]*models.Asset{}
	for _, asset := range assets {
		byURL[asset.URL] = asset
	}
	for _, path := range []string{"/nacos", "/admin/", "/admin/users/"} {
		if byURL[site.URL+path] == nil {
			t.Errorf("extended asset missing: %s", path)
		}
	}
	root := byURL[site.URL]
	if root == nil {
		root = byURL[site.URL+"/"]
	}
	if root == nil || !strings.Contains(strings.Join(root.Products, ","), "weblogic") || !strings.Contains(strings.Join(root.Products, ","), "apache-activemq") {
		t.Fatalf("later fingerprints discarded: %+v", root)
	}
	if len(assets) != 4 {
		t.Fatalf("replacement dictionary ignored or duplicates introduced: %d", len(assets))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) < 2 {
		t.Fatal("missing final delivery receipt")
	}
	web := map[string]bool{}
	for _, asset := range delivered[0].Assets {
		web[asset.URL] = true
	}
	if !web[site.URL+"/nacos"] || !web[site.URL+"/admin/users/"] {
		t.Fatal("extended discoveries absent from X payload")
	}
	checkpoint, err := core.LoadTaskCheckpoint(started.ID)
	if err != nil || !strings.Contains(checkpoint.Request, `"veo_wordlist":"admin/\nusers/"`) || !strings.Contains(checkpoint.Request, `"veo_recursive":true`) {
		t.Fatalf("custom settings lost on resume: %v", err)
	}
	for _, stage := range []string{"veo-active", "veo-dir"} {
		state := checkpoint.StageStates[activeStageKey(stage, "batch")]
		if state.Status != "success" || state.Count != 2 {
			t.Errorf("checkpoint %s: %+v", stage, state)
		}
	}
}

func TestVEOOptionsRejectInvalidSettingsBeforeTaskStarts(t *testing.T) {
	for _, req := range []*searchReq{
		{VEODir: true, VEODepth: -1}, {VEODir: true, VEODictMode: "replace"}, {VEODir: true, VEODictMode: "bad"},
		{VEODir: true, VEODictMode: "replace", VEOWordlist: "../private"},
	} {
		if err := req.validateVEO(); err == nil {
			t.Errorf("invalid settings accepted: %+v", req)
		}
	}
	off := false
	if err := (&searchReq{VEOActive: true, VEOFingerprint: &off}).validateVEO(); err == nil {
		t.Fatal("enhanced fingerprint enabled without base fingerprint")
	}
}

func TestVEODirectoriesSaveCheckpointAndDeliverDistinctURLs(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	var mu sync.Mutex
	var delivered []hae.IngestRequest
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload hae.IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			http.Error(w, "invalid", 400)
			return
		}
		mu.Lock()
		delivered = append(delivered, payload)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(payload.Assets), Total: len(payload.Assets), TaskID: 92})
	}))
	defer receiver.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/admin/" || r.URL.Path == "/docs/" {
			fmt.Fprint(w, "<title>Apache ActiveMQ</title>path="+r.URL.Path)
			return
		}
		http.NotFound(w, r)
	}))
	defer site.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "fixture")
	srv.cfg = &config.Config{}
	srv.sources = map[string]source.Source{}
	srv.store = newRunStore(5)
	srv.portscanJobs = map[string]*portscanJob{}
	payload, _ := json.Marshal(map[string]any{"target": site.URL, "sources": []string{"test-nonexistent-source"}, "veo_dir": true, "auto_js": false, "active": false, "probe": false, "timeout": 10, "concurrency": 4})
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(payload)))
	if response.Code != 202 {
		t.Fatalf("start: %d %s", response.Code, response.Body.String())
	}
	var started struct {
		ID     string `json:"id"`
		Probe  bool   `json:"probe"`
		VEODir bool   `json:"veo_dir"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &started)
	if !started.Probe || !started.VEODir {
		t.Fatal("directory option failed to enable prerequisite probe")
	}
	var sessionID int
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		entry, _ := srv.store.get(started.ID)
		entry.mu.Lock()
		ready := entry.AssetXIngest != nil
		sessionID = entry.DBID
		status, message := entry.Status, entry.ErrMsg
		entry.mu.Unlock()
		if ready {
			if status != "done" {
				t.Fatalf("run failed: %s %s", status, message)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	assets, err := core.LoadSession(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, asset := range assets {
		if asset.Source == "veo-dir" {
			found[asset.URL] = true
		}
	}
	if !found[site.URL+"/admin/"] || !found[site.URL+"/docs/"] {
		t.Fatalf("distinct directory URLs lost in saved session: %v", found)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) < 2 {
		t.Fatalf("missing delivery confirmation: %d", len(delivered))
	}
	web := map[string]bool{}
	for _, asset := range delivered[0].Assets {
		web[asset.URL] = true
	}
	if !web[site.URL+"/admin/"] || !web[site.URL+"/docs/"] {
		t.Fatal("directories lost in X payload")
	}
	if delivered[len(delivered)-1].Task.Raw.(map[string]any)["delivery_status"] != "delivered" {
		t.Fatal("delivery not confirmed")
	}
	checkpoint, err := core.LoadTaskCheckpoint(started.ID)
	if err != nil || !strings.Contains(checkpoint.Request, `"veo_dir":true`) {
		t.Fatalf("option lost on resume: %v", err)
	}
	state := checkpoint.StageStates[activeStageKey("veo-dir", "batch")]
	if state.Status != "success" || state.Count != 2 {
		t.Fatalf("directory checkpoint missing: %+v", state)
	}
}
