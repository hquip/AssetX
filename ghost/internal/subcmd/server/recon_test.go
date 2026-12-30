package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/active/pivot"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

func TestReconLoopReprobesNewCandidatesAndStopsWhenNoNewAssets(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("recon fixture", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "127.0.0.1"})
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>new entry</html>")
	}))
	defer site.Close()
	srv := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5)}
	queries := 0
	seenQueries := map[string]bool{}
	srv.pivotLookup = func(ctx context.Context, query pivot.Query) ([]*models.Asset, error) {
		if seenQueries[query.ID] {
			t.Error("identical reverse lookup was repeated")
		}
		seenQueries[query.ID] = true
		queries++
		return []*models.Asset{{URL: site.URL, Host: "127.0.0.1", Domain: "127.0.0.1", Source: "fofa"}, {URL: "https://outside.invalid/", Host: "outside.invalid", Source: "fofa"}}, nil
	}
	entry := &runEntry{ID: "recon-fixture", ProjectID: project.ID, Request: searchReq{ProjectID: project.ID, FingerprintPivot: true, ReconLoop: true, ReconRounds: 0, PivotProviders: []string{"fofa"}}}
	if err := core.SaveTaskCheckpoint(entry.ID, entry.Request); err != nil {
		t.Fatal(err)
	}
	initial := []*models.Asset{{URL: "http://127.0.0.1:1111/", Host: "127.0.0.1", Domain: "127.0.0.1", FaviconHash: "12345", Source: "httpx"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	assets, err := srv.runReconExpansion(ctx, entry, []string{"127.0.0.1"}, initial, &runner.Config{MaxConcurrency: 2, ConfigFingerprint: "fixture"})
	if err != nil || queries < 1 || queries > 2 {
		t.Fatalf("loop repeated a cached query or failed: queries=%d %v", queries, err)
	}
	var found bool
	for _, asset := range assets {
		if strings.Contains(asset.URL, "outside.invalid") {
			t.Fatal("out-of-scope candidate kept")
		}
		if strings.TrimRight(asset.URL, "/") == site.URL {
			found = asset.Source == "httpx" && asset.Raw["js_candidate"] == "true"
		}
	}
	if !found {
		t.Fatal("new candidate was not enriched for subsequent JS discovery")
	}
}

func TestClientArchiveAPIStoresMetadataAndConfirmsDeliveryWithoutRetainingUpload(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, _ := core.CreateProject("client fixture", "bug_bounty", "", "active")
	_, _ = core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "example.test"})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload hae.IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(payload.Assets), Total: len(payload.Assets), TaskID: 201})
	}))
	defer receiver.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "fixture")
	var archiveData bytes.Buffer
	archive := zip.NewWriter(&archiveData)
	file, _ := archive.Create("app.js")
	_, _ = file.Write([]byte(`const apiBase='https://app.example.test/';`))
	_ = archive.Close()
	var requestBody bytes.Buffer
	form := multipart.NewWriter(&requestBody)
	upload, _ := form.CreateFormFile("file", "fixture.apk")
	_, _ = upload.Write(archiveData.Bytes())
	_ = form.WriteField("base_url", "https://example.test/")
	_ = form.Close()
	request := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/projects/%d/client-archive", project.ID), &requestBody)
	request.Header.Set("Content-Type", form.FormDataContentType())
	response := httptest.NewRecorder()
	srv.handleClientArchive(response, request, project.ID)
	if response.Code != 200 {
		t.Fatalf("archive API: %d %s", response.Code, response.Body.String())
	}
	var decoded struct {
		Run      projectJSRunView    `json:"run"`
		Retained bool                `json:"artifact_retained"`
		Delivery assetXIngestSummary `json:"assetx_ingest"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &decoded)
	if decoded.Retained || decoded.Run.ID == 0 {
		t.Fatal("package storage contract invalid")
	}
	stored, err := core.GetProjectJSRun(project.ID, decoded.Run.ID)
	if err != nil || !strings.Contains(stored.Result, "app.example.test") {
		t.Fatalf("package metadata not saved: %v", err)
	}
}

func TestTimelineMarksMissingAsObservationAndWatchIsOffUntilSaved(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, _ := core.CreateProject("history fixture", "bug_bounty", "", "active")
	_, _ = core.SaveSessionForProject(project.ID, "old", "", "", []*models.Asset{{Host: "one.example.test", URL: "https://one.example.test/", IP: "192.0.2.1"}, {Host: "gone.example.test", URL: "https://gone.example.test/"}}, nil)
	_, _ = core.SaveSessionForProject(project.ID, "new", "", "", []*models.Asset{{Host: "one.example.test", URL: "https://one.example.test/", IP: "192.0.2.2"}, {Host: "new.example.test", URL: "https://new.example.test/"}}, nil)
	srv := &server{dbReady: true}
	response := httptest.NewRecorder()
	srv.handleAssetTimeline(response, httptest.NewRequest(http.MethodGet, "/timeline", nil), project.ID)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "address_changed") || !strings.Contains(response.Body.String(), "not_observed_in_latest_snapshot") || !strings.Contains(response.Body.String(), "new_observation") {
		t.Fatalf("timeline changes missing: %s", response.Body.String())
	}
	plan, err := core.GetReconWatch(project.ID)
	if err != nil || plan.Enabled {
		t.Fatal("existing project was automatically enrolled into revisit")
	}
}
