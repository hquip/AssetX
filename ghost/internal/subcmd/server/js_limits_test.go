package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestProjectJSCrawlLimitsKeepZeroAndLargePositiveValues(t *testing.T) {
	for _, value := range []int{0, 3001} {
		seeds := make([]string, 501)
		for index := range seeds {
			seeds[index] = fmt.Sprintf("https://s%d.example.test/", index)
		}
		request := jscrawlReq{Seeds: seeds, MaxDepth: value, MaxPages: value, MaxBodyMB: value, MaxInlineScripts: value}
		_, cfg, err := normalizedProjectJSCrawl(&request)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Normalize()
		if cfg.MaxDepth != value || cfg.MaxPages != value || cfg.MaxBodyBytes != int64(value)*1024*1024 || cfg.MaxInlineScripts != value || len(cfg.Seeds) != 501 {
			t.Fatalf("request was silently restricted: %+v", cfg)
		}
	}
}

func TestJSZeroTaskTimeoutRemainsCancellableWithoutDefaultDeadline(t *testing.T) {
	srv := &server{cfg: &config.Config{}}
	parent, cancelParent := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(parent)
	ctx, cancel := srv.jsCrawlNetworkCtx(request, 0, "")
	defer cancel()
	if _, exists := ctx.Deadline(); exists {
		t.Fatal("zero replaced with default task deadline")
	}
	cancelParent()
	if ctx.Err() != context.Canceled {
		t.Fatalf("task did not inherit cancellation: %v", ctx.Err())
	}
	ctx, cancel = srv.jsCrawlNetworkCtx(httptest.NewRequest(http.MethodPost, "/", nil), 1200, "")
	defer cancel()
	deadline, exists := ctx.Deadline()
	if !exists || time.Until(deadline) < 1199*time.Second {
		t.Fatal("positive task deadline was replaced with old 600s clamp")
	}
}

func TestAutomaticJSUsesUnlimitedDefaultsWithoutTruncatingSeeds(t *testing.T) {
	srv, _ := setupJSIntelTestServer(t)
	project, err := core.CreateProject("Unlimited JS", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "example.test"}); err != nil {
		t.Fatal(err)
	}
	var assets []*models.Asset
	for index := 0; index < 501; index++ {
		assets = append(assets, autoJSTestAsset(fmt.Sprintf("https://app%d.example.test/", index), "example.test", 200, "text/html", 100, true))
	}
	submission, count, err := srv.prepareProjectAutoJSIntel(&runEntry{ProjectID: project.ID, ID: "unlimited-auto"}, searchReq{AutoJS: true}, assets)
	if err != nil {
		t.Fatal(err)
	}
	cfg := submission.prepared.cfg
	if count != 501 || len(cfg.Seeds) != 501 || cfg.MaxDepth != 0 || cfg.MaxPages != 0 || cfg.MaxBodyBytes != 0 || cfg.MaxInlineScripts != 0 || cfg.RatePerSecond != 0 || cfg.CrawlDurationSec != 0 || submission.prepared.body.HardTimeoutSec != 0 {
		t.Fatalf("automatic JS kept hidden caps: count=%d cfg=%+v", count, cfg)
	}
}
