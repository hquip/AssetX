package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
)

func (s *server) handleClientArchive(w http.ResponseWriter, r *http.Request, projectID int) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	project, policy, err := loadProjectAutoJSPolicy(projectID)
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 100<<20)
	if err = r.ParseMultipartForm(8 << 20); err != nil {
		writeError(w, 400, "invalid or oversized package upload")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, 400, "package file required")
		return
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, 100<<20+1))
	if err != nil || len(body) > 100<<20 {
		writeError(w, 400, "package file exceeds processing budget")
		return
	}
	base := strings.TrimSpace(r.FormValue("base_url"))
	if base == "" && len(policy.roots) > 0 {
		base = "https://" + policy.roots[0] + "/"
	}
	if base == "" {
		writeError(w, 400, "base_url or project root-domain scope required")
		return
	}
	base = canonicalAutoJSURL(base)
	if base == "" {
		writeError(w, 400, "valid HTTP base_url required")
		return
	}
	feature := true
	cfg := jscrawl.Config{Seeds: []string{base}, DiscoveryRoots: policy.roots, ExcludePatterns: policy.patterns, DiscoverApplications: &feature, ParseAPIDocs: &feature, FollowDiscovered: &feature, SameHostOnly: true, MaxPages: 0, UseAST: true}
	result, err := jscrawl.AnalyzeClientArchive(header.Filename, body, base, cfg)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	name := "Client archive - " + result.ClientArtifact.Filename
	if len(name) > 120 {
		name = name[:120]
	}
	configJSON, _ := json.Marshal(map[string]any{"client_archive": result.ClientArtifact, "base_url": base, "follow_discovered": r.FormValue("follow_discovered") == "true"})
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: projectID, Name: name, Seeds: "[]", Config: string(configJSON), Status: "running", Attempt: 1})
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	if r.FormValue("follow_discovered") == "true" && project.Status == "active" {
		var seeds []string
		seen := map[string]bool{}
		for _, item := range result.Discoveries {
			if item.InScope && !seen[item.FollowURL] {
				seen[item.FollowURL] = true
				seeds = append(seeds, item.FollowURL)
			}
		}
		if len(seeds) > 0 {
			cfg.Seeds = seeds
			live := jscrawl.Crawl(r.Context(), cfg)
			result.Pages = append(result.Pages, live.Pages...)
			result.JavaScript = append(result.JavaScript, live.JavaScript...)
			result.SourceMaps = append(result.SourceMaps, live.SourceMaps...)
			jscrawl.FinalizeResult(result)
		}
	}
	payload, _ := json.Marshal(result)
	finished, err := core.CompleteProjectJSRun(projectID, run.ID, "done", "", payload, structuredJSResult(result))
	if err != nil {
		writeProjectStorageError(w, err)
		return
	}
	assets := jsAssetsForAssetX(result, time.Now().UTC())
	for _, item := range result.Discoveries {
		if !item.InScope {
			continue
		}
		assets = append(assets, hae.IngestAsset{Type: "domain", Host: item.Host, Domain: core.RootDomain(item.Host), Risk: "info", Tags: []string{"client-artifact", "discovered-entry"}, Scope: core.RootDomain(item.Host), Extra: map[string]any{"client_artifact": result.ClientArtifact, "discovery": item}})
	}
	delivery := s.ingestAssetX(hae.IngestRequest{Vendor: project.Name, Task: assetXTask(assetXJSRunExtID(finished), name, base, "done", len(assets), map[string]any{"ghost_project_id": projectID, "ghost_js_run_id": run.ID, "entrypoint": "client-archive", "artifact_sha256": result.ClientArtifact.SHA256}), Assets: assets}, 0)
	writeJSON(w, 200, map[string]any{"run": projectJSRunResponse(finished, true), "result": result, "assetx_ingest": delivery, "artifact_retained": false, "message": fmt.Sprintf("Parsed %d package entries", result.ClientArtifact.ParsedEntries)})
}
