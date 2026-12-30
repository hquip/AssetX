package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/runner"
)

func TestMobileConfigurationReusesCredentialsWithoutMutatingSettings(t *testing.T) {
	srv := &server{cfg: &config.Config{Engines: map[string]config.EngineConfig{"zerozone": {Key: "private-fixture"}}}}
	cfg := srv.buildRunnerConfigOpts([]string{"zerozone_mobile"}, 0, false)
	req := searchReq{Sources: []string{"zerozone_mobile"}, MobileType: "miniapp", Timeout: 0}
	if err := configureMobileCollection(cfg, &req); err != nil {
		t.Fatal(err)
	}
	settings := cfg.SourceConfigs["zerozone_mobile"].(map[string]any)
	if settings["key"] != "private-fixture" || settings["asset_type"] != "miniapp" || cfg.Timeout != 0 || cfg.Cache != nil {
		t.Fatal("mobile settings not correctly configured")
	}
	if base := cfg.SourceConfigs["zerozone"].(map[string]any); base["asset_type"] != nil {
		t.Fatal("mutated standard engine settings")
	}
	response := httptest.NewRecorder()
	srv.handleMobileStatus(response, httptest.NewRequest("GET", "/api/mobile/status", nil))
	if response.Code != 200 || strings.Contains(response.Body.String(), "private-fixture") || !strings.Contains(response.Body.String(), `"configured":true`) {
		t.Fatalf("unsafe readiness response: %s", response.Body.String())
	}
}

func TestMobileAutomaticModeUsesIncludedProjectRoots(t *testing.T) {
	roots, err := mobileRootsFromScopes([]core.ProjectScope{{ScopeType: "root_domain", Value: "example.test"}, {ScopeType: "root_domain", Value: "*.second.test"}, {ScopeType: "root_domain", Value: "excluded.test"}, {ScopeType: "exclude", Value: "excluded.test"}, {ScopeType: "company", Value: "not a root"}})
	if err != nil || len(roots) != 2 || roots[0] != "example.test" || roots[1] != "second.test" {
		t.Fatalf("roots=%v err=%v", roots, err)
	}
	if _, err := mobileRootsFromScopes([]core.ProjectScope{{ScopeType: "keyword", Value: "brand"}}); err == nil {
		t.Fatal("missing root scope accepted")
	}
}

func TestMobileValidationAndNoArtificialDeadline(t *testing.T) {
	cfg := &runner.Config{SourceConfigs: map[string]any{}}
	req := searchReq{Sources: []string{"zerozone_mobile"}, MobileType: "invalid"}
	if configureMobileCollection(cfg, &req) == nil {
		t.Fatal("invalid type accepted")
	}
	ctx, cancel := collectionContext(context.Background(), 0)
	if _, ok := ctx.Deadline(); ok {
		t.Fatal("zero timeout gained an artificial deadline")
	}
	cancel()
	if ctx.Err() != context.Canceled {
		t.Fatal("unlimited task cannot be canceled")
	}
	ctx, cancel = collectionContext(context.Background(), time.Second)
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("positive timeout ignored")
	}
	srv := &server{cfg: &config.Config{}, dbReady: true}
	for _, body := range []string{`{"query":"test"}`, `{"project_id":1,"query":"","query_field":"keyword"}`, `{"project_id":1,"query":"test","asset_type":"invalid"}`, `{"project_id":1,"query":"test","max_assets":-1}`} {
		response := httptest.NewRecorder()
		srv.handleMobileRun(response, httptest.NewRequest("POST", "/api/mobile/run", strings.NewReader(body)))
		if response.Code != 400 {
			t.Fatalf("invalid request accepted: %d %s", response.Code, body)
		}
	}
}
