package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestInstallRunCancelHonorsEarlyCancel(t *testing.T) {
	entry := &runEntry{Canceled: true}
	ctx, cancel := context.WithCancel(context.Background())
	installRunCancel(entry, cancel)
	select {
	case <-ctx.Done():
	default:
		t.Fatal("early cancellation was not propagated when worker installed cancel")
	}
}

func TestFreshRunSourcesAreIndependent(t *testing.T) {
	first := freshRunSources()
	second := freshRunSources()
	if first["fofa"] == nil || second["fofa"] == nil {
		t.Fatal("fresh source registry is missing fofa")
	}
	if first["fofa"] == second["fofa"] {
		t.Fatal("concurrent runs would share the same mutable source instance")
	}
}

func strictRegressionAssets() []*models.Asset {
	return []*models.Asset{
		models.NewAsset().WithHost("api.giftatdw.com").WithPort(443),
		models.NewAsset().WithHost("giftatdw.oss-eu-west-1.aliyuncs.com").WithPort(443).
			WithSource("cloud_bucket"),
	}
}

func TestHandleDedupApplyPreservesStrictFilter(t *testing.T) {
	entry := &runEntry{
		ID:        "strict-dedup",
		Target:    "giftatdw.com",
		Strict:    true,
		Targets:   []string{"giftatdw.com"},
		Assets:    strictRegressionAssets(),
		RawAssets: strictRegressionAssets(),
	}
	srv := &server{store: newRunStore(5)}
	srv.store.put(entry)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/dedup_apply?id=strict-dedup&strategy=smart", nil)
	srv.handleDedupApply(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dedup apply status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(entry.Assets) != 1 || entry.Assets[0].Host != "api.giftatdw.com" {
		t.Fatalf("dedup apply widened strict results: %+v", entry.Assets)
	}
}

func TestHandleSessionLoadFiltersPersistedStrictRaw(t *testing.T) {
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
		t.Fatalf("InitDB: %v", err)
	}
	assets := strictRegressionAssets()
	sid, err := core.SaveSessionWithRaw(
		"strict history", "giftatdw.com", "giftatdw.com", assets, assets,
		map[string]any{"strict": true},
	)
	if err != nil {
		t.Fatalf("SaveSessionWithRaw: %v", err)
	}

	srv := &server{store: newRunStore(5), dbReady: true}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/sessions/load?id=%d", sid), nil)
	srv.handleSessionLoad(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session load status=%d body=%s", rec.Code, rec.Body.String())
	}
	entry, ok := srv.store.get(fmt.Sprintf("db-%d", sid))
	if !ok {
		t.Fatal("loaded session was not added to run store")
	}
	if !entry.Strict || len(entry.Assets) != 1 || len(entry.RawAssets) != 1 {
		t.Fatalf("strict history leaked raw assets: strict=%v assets=%d raw=%d", entry.Strict, len(entry.Assets), len(entry.RawAssets))
	}
	if entry.Assets[0].Host != "api.giftatdw.com" {
		t.Fatalf("unexpected strict history result: %+v", entry.Assets)
	}
}

func TestHandleSessionLoadHydratesLegacyWaybackFields(t *testing.T) {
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
		t.Fatalf("InitDB: %v", err)
	}
	legacy := models.NewAsset().
		WithURL("https://api.example.com:8443/.well-known/assetlinks.json").
		WithTitle("[200] application/json").
		WithSource("wayback").
		WithRaw("host", "api.example.com")
	sid, err := core.SaveSessionWithRaw(
		"legacy wayback", "example.com", "example.com",
		[]*models.Asset{legacy}, []*models.Asset{legacy}, map[string]any{"strict": true},
	)
	if err != nil {
		t.Fatalf("SaveSessionWithRaw: %v", err)
	}

	srv := &server{store: newRunStore(5), dbReady: true}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/sessions/load?id=%d", sid), nil)
	srv.handleSessionLoad(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session load status=%d body=%s", rec.Code, rec.Body.String())
	}
	entry, ok := srv.store.get(fmt.Sprintf("db-%d", sid))
	if !ok || len(entry.Assets) != 1 {
		t.Fatalf("legacy Wayback session not loaded: ok=%v assets=%d", ok, len(entry.Assets))
	}
	got := entry.Assets[0]
	if got.Host != "api.example.com" || got.Protocol != "https" || got.Port != 8443 {
		t.Fatalf("legacy URL fields not hydrated: %+v", got)
	}
	if got.Key() != "https://api.example.com:8443/.well-known/assetlinks.json" {
		t.Fatalf("legacy Wayback URL key changed: %q", got.Key())
	}
}
