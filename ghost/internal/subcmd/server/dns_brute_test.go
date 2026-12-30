package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/subdomain"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/source"
)

func TestScopedDNSRootsPreserveDelegatedProjectBoundary(t *testing.T) {
	scopes := []core.ProjectScope{{ScopeType: "root_domain", Value: "service.example.test"}, {ScopeType: "exclude", Value: "private.service.example.test"}}
	roots, excluded, err := scopedDNSRoots([]string{"service.example.test", "https://service.example.test/", "private.service.example.test"}, scopes, true)
	if err != nil || len(roots) != 1 || roots[0] != "service.example.test" || len(excluded) != 1 {
		t.Fatalf("scope boundaries: %v %v %v", roots, excluded, err)
	}
	for _, target := range []string{"example.test", "notservice.example.test", "outside.test"} {
		if _, _, err := scopedDNSRoots([]string{target}, scopes, true); err == nil {
			t.Fatalf("outside scope allowed: %s", target)
		}
	}
	if _, _, err := scopedDNSRoots([]string{"person@service.example.test", "127.0.0.1"}, scopes, true); err == nil {
		t.Fatal("non-domain target accepted")
	}
}

func TestIndependentDNSDoesNotEnableOtherActiveStages(t *testing.T) {
	pivots := chainPivots{Roots: map[string]struct{}{"example.test": {}}}
	_, steps, enabled := postCollectionPlan(&searchReq{DNSBrute: true}, pivots)
	if enabled || steps != 0 {
		t.Fatal("DNS-only option enabled web or port stages")
	}
	_, activeSteps, _ := postCollectionPlan(&searchReq{Active: true, DNSBrute: true}, pivots)
	_, legacySteps, _ := postCollectionPlan(&searchReq{Active: true}, pivots)
	if activeSteps != legacySteps-1 {
		t.Fatal("full active plan double-counted independent DNS discovery")
	}
}

func TestDNSDiscoverySavesAndDeliversWithoutMeasurementResults(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("DNS-only fixture", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "example.test"}); err != nil {
		t.Fatal(err)
	}
	var mutex sync.Mutex
	var delivered []hae.IngestRequest
	receiver := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload hae.IngestRequest
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Error(err)
			http.Error(writer, "bad JSON", 400)
			return
		}
		mutex.Lock()
		delivered = append(delivered, payload)
		mutex.Unlock()
		_ = json.NewEncoder(writer).Encode(hae.IngestResult{Inserted: len(payload.Assets), Total: len(payload.Assets), TaskID: 45})
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "fixture")
	srv.cfg = &config.Config{}
	srv.sources = map[string]source.Source{}
	srv.store = newRunStore(5)
	srv.portscanJobs = map[string]*portscanJob{}
	srv.dnsBruteLookup = func(ctx context.Context, root string, cfg subdomain.Config) ([]*subdomain.Result, error) {
		if root != "example.test" || cfg.WordlistPath != "builtin:top20000" {
			return nil, fmt.Errorf("unexpected DNS inputs")
		}
		return []*subdomain.Result{{Name: "new.example.test", IPs: []string{"127.0.0.2"}}}, nil
	}
	payload, _ := json.Marshal(map[string]any{"project_id": project.ID, "target": "example.test", "sources": []string{"test-nonexistent-source"}, "dns_brute": true, "active": false, "probe": false, "auto_js": false, "auto_history": false, "timeout": 3})
	response := httptest.NewRecorder()
	srv.handleRun(response, httptest.NewRequest(http.MethodPost, "/api/run", bytes.NewReader(payload)))
	if response.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", response.Code, response.Body.String())
	}
	var started struct {
		ID          string `json:"id"`
		DNSWordlist string `json:"dns_wordlist"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &started)
	if started.DNSWordlist != "builtin:top20000" {
		t.Fatal("default dictionary missing")
	}
	deadline := time.Now().Add(5 * time.Second)
	var sessionID int
	for time.Now().Before(deadline) {
		entry, _ := srv.store.get(started.ID)
		entry.mu.Lock()
		ready := entry.AssetXIngest != nil
		sessionID = entry.DBID
		status := entry.Status
		entry.mu.Unlock()
		if ready {
			if status != "done" {
				t.Fatalf("DNS-only collection failed: %s", status)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	assets, err := core.LoadSession(sessionID)
	if err != nil || len(assets) != 1 || assets[0].Host != "new.example.test" || assets[0].Source != "subdomain_brute" {
		t.Fatalf("discovery not saved: %+v %v", assets, err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(delivered) != 2 || len(delivered[0].Assets) != 1 || delivered[0].Assets[0].Host != "new.example.test" {
		t.Fatalf("discovery missing from receiver: %d batches", len(delivered))
	}
	if delivered[1].Task.Raw.(map[string]any)["delivery_status"] != "delivered" {
		t.Fatal("DNS assets lacked final delivery receipt")
	}
	checkpoint, err := core.LoadTaskCheckpoint(started.ID)
	if err != nil || !strings.Contains(checkpoint.Request, `"dns_brute":true`) {
		t.Fatalf("DNS configuration lost on resume: %v", err)
	}
	state := checkpoint.StageStates[activeStageKey("dnsbrute", "example.test")]
	if state.Status != "success" || state.Count != 1 {
		t.Fatalf("DNS checkpoint missing: %+v", state)
	}
}
