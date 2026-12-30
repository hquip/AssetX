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

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
)

func TestProjectDiscoverySavesDocumentsEvidenceRelationsAndDeliversToX(t *testing.T) {
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("discovery fixture", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var delivered []hae.IngestRequest
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ingest" {
			_ = json.NewEncoder(w).Encode(map[string]any{"rules": []any{}})
			return
		}
		var payload hae.IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			http.Error(w, "invalid", 400)
			return
		}
		mu.Lock()
		delivered = append(delivered, payload)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(hae.IngestResult{Inserted: len(payload.Assets), Total: len(payload.Assets), TaskID: 102})
	}))
	defer receiver.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html>sub application</html>")
			return
		}
		http.NotFound(w, r)
	}))
	defer secondary.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<script src="/app.js"></script>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `const environments={test:%q};axios.create({baseURL:environments.test});`, secondary.URL)
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"openapi":"3.0.0","info":{"title":"Fixture API"},"paths":{"/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","schema":{"type":"integer"}}]}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	srv := newAssetXOutboxTestServer(t, receiver.URL, "fixture")
	srv.cfg = &config.Config{}
	srv.store = newRunStore(5)
	body, _ := json.Marshal(map[string]any{"project_id": project.ID, "name": "fixture", "seeds": []string{site.URL}, "max_pages": 50, "same_host_only": true,
		"discover_applications": true, "parse_api_docs": true, "follow_discovered": true, "use_ast": true, "timeout_sec": 2, "hard_timeout_sec": 10})
	var request jsIntelRunRequest
	if err = json.Unmarshal(body, &request); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	srv.submitJSIntelRun(response, httptest.NewRequest(http.MethodPost, "/api/js-intel/run", bytes.NewReader(body)), request)
	if response.Code != 200 {
		t.Fatalf("project crawl: %d %s", response.Code, response.Body.String())
	}
	var execution struct {
		Run    core.ProjectJSRun `json:"run"`
		Result *jscrawl.Result   `json:"result"`
	}
	_ = json.Unmarshal(response.Body.Bytes(), &execution)
	stored, err := core.GetProjectJSRun(project.ID, execution.Run.ID)
	if err != nil {
		t.Fatal(err)
	}
	var result jscrawl.Result
	if err = json.Unmarshal([]byte(stored.Result), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.APIDocuments) != 1 || len(result.Discoveries) < 2 || result.Relations == nil || len(result.Relations.Edges) == 0 {
		t.Fatalf("saved discovery metadata incomplete: docs=%d discoveries=%d", len(result.APIDocuments), len(result.Discoveries))
	}
	var followed bool
	for _, item := range result.Discoveries {
		if strings.HasPrefix(item.URL, secondary.URL) {
			followed = item.InScope && item.Followed
		}
	}
	if !followed {
		t.Fatal("new project entry was not collected")
	}
	resume, err := loadJSIntelResume(project.ID, stored.ID)
	if err != nil || resume == nil {
		t.Fatalf("resume: %v", err)
	}
	var restoredDocs int
	for _, page := range resume.Pages {
		restoredDocs += len(page.APIDocuments)
	}
	if restoredDocs != 0 {
		t.Fatal("completed task retained redundant checkpoint data")
	}
	checkpointRun, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "checkpoint fixture", Seeds: "[]", Config: "{}", Status: "queued", Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range result.Pages {
		if len(page.APIDocuments) > 0 {
			payload, _ := json.Marshal(jscrawl.PageCheckpoint{Page: page})
			if err = core.SaveProjectJSPageCheckpoint(project.ID, checkpointRun.ID, page.URL, payload); err != nil {
				t.Fatal(err)
			}
		}
	}
	resumed, err := loadJSIntelResume(project.ID, checkpointRun.ID)
	if err != nil || len(resumed.Pages) != 1 || len(resumed.Pages[0].APIDocuments) != 1 {
		t.Fatalf("interrupted task lost document checkpoint: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) < 2 {
		t.Fatal("delivery confirmation missing")
	}
	var receivedDocs, receivedDiscoveries bool
	var receivedAssets []hae.IngestAsset
	for _, batch := range delivered {
		receivedAssets = append(receivedAssets, batch.Assets...)
	}
	for _, asset := range receivedAssets {
		extra, ok := asset.Extra.(map[string]any)
		if !ok {
			continue
		}
		if extra["api_documents"] != nil {
			receivedDocs = true
		}
		if extra["application_discoveries"] != nil {
			receivedDiscoveries = true
		}
	}
	if !receivedDocs || !receivedDiscoveries {
		t.Fatal("new findings absent from X payload")
	}
	if delivered[len(delivered)-1].Task.Raw.(map[string]any)["delivery_status"] != "delivered" {
		t.Fatal("X delivery not confirmed")
	}
}

func TestCollectionRelationsRetainURLsAndWeakSharedFaviconEvidence(t *testing.T) {
	srv := &server{store: newRunStore(3)}
	assets := []*models.Asset{
		{Host: "one.example.test", Domain: "one.example.test", URL: "https://one.example.test/", FaviconHash: "shared-icon", Raw: map[string]string{"cert_sha256": "shared-certificate"}},
		{Host: "two.example.test", Domain: "two.example.test", URL: "https://two.example.test/", FaviconHash: "shared-icon", Raw: map[string]string{"cert_sha256": "shared-certificate"}},
	}
	entry := &runEntry{ID: "fixture-relations", Status: "done", Assets: assets}
	srv.store.put(entry)
	response := httptest.NewRecorder()
	srv.handleRelations(response, httptest.NewRequest(http.MethodGet, "/api/relations?id=fixture-relations", nil))
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	var graph relationsResp
	_ = json.Unmarshal(response.Body.Bytes(), &graph)
	var icons, certificates, iconEdges int
	for _, node := range graph.Nodes {
		if node.Type == "favicon" {
			icons++
		}
		if node.Type == "certificate" {
			certificates++
		}
	}
	for _, edge := range graph.Edges {
		if edge.Relation == "shares_favicon_hint" {
			iconEdges++
			if edge.Confidence != "low" {
				t.Fatal("favicon asserted ownership")
			}
		}
	}
	if icons != 1 || certificates != 1 || iconEdges != 2 || len(entry.snapshotAssets()) != 2 {
		t.Fatalf("relation grouping lost distinct assets: %+v", graph)
	}
}
