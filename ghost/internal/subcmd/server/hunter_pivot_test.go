package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/active/pivot"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

func TestHunterExplicitSelectionAndCachedResultsRespectProjectScope(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, _ := core.CreateProject("Hunter fixture", "src", "", "active")
	_, _ = core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "service.example.test"})
	request := searchReq{ProjectID: project.ID, FingerprintPivot: true, PivotProviders: []string{"hunter"}}
	if err := request.validateVEO(); err != nil {
		t.Fatal(err)
	}
	srv := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5)}
	calls := 0
	srv.pivotLookup = func(ctx context.Context, query pivot.Query) ([]*models.Asset, error) {
		calls++
		if query.Provider != "hunter" || !strings.Contains(query.Query, `cert.serial_number="2748"`) {
			t.Fatalf("wrong native query: %+v", query)
		}
		return []*models.Asset{
			{Host: "api.service.example.test", Protocol: "https", Port: 443},
			{Host: "api.service.example.test.attacker.test", Protocol: "https"},
			{Host: "api.other.example.test", Protocol: "https"},
		}, nil
	}
	entry := &runEntry{ID: "hunter-cache-fixture", ProjectID: project.ID, Request: request}
	if err := core.SaveTaskCheckpoint(entry.ID, request); err != nil {
		t.Fatal(err)
	}
	for iteration := 0; iteration < 2; iteration++ {
		results, err := srv.runFingerprintPivots(context.Background(), entry, []string{"service.example.test"}, []*models.Asset{{Host: "service.example.test", Raw: map[string]string{"cert_serial": "0abc"}}}, &runner.Config{ConfigFingerprint: "fixture"})
		if err != nil || len(results) != 1 || results[0].Host != "api.service.example.test" || results[0].Raw["pivot_provider"] != "hunter" {
			t.Fatalf("iteration %d returned unscoped results: %+v %v", iteration, results, err)
		}
	}
	if calls != 1 {
		t.Fatalf("cached query was repeated: %d", calls)
	}

	response := httptest.NewRecorder()
	srv.handleDiscoveryStatus(response, httptest.NewRequest(http.MethodGet, "/status", nil))
	var status struct {
		Supported []string `json:"fingerprint_providers_supported"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil || !strings.Contains(strings.Join(status.Supported, ","), "hunter") {
		t.Fatalf("supported provider status omitted Hunter: %s", response.Body.String())
	}
}
