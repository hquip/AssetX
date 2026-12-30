package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/veo"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

func (r *searchReq) veoFingerprintEnabled() bool {
	return r == nil || r.VEOFingerprint == nil || *r.VEOFingerprint
}

func (r *searchReq) validateVEO() error {
	if r.ReconRounds < 0 {
		return fmt.Errorf("recon_rounds must be 0 (unlimited) or positive")
	}
	for _, provider := range r.PivotProviders {
		if provider != "fofa" && provider != "shodan" && provider != "hunter" {
			return fmt.Errorf("unsupported fingerprint pivot provider")
		}
	}
	if r.VEOActive && !r.veoFingerprintEnabled() {
		return fmt.Errorf("veo_active requires veo_fingerprint")
	}
	if r.VEODir {
		if r.VEODepth < 0 {
			return fmt.Errorf("veo_depth must be 0 (unlimited) or positive")
		}
		if r.VEODictMode == "" {
			r.VEODictMode = "merge"
		}
		_, err := veo.BuildDictionary(r.VEOWordlist, r.VEODictMode)
		return err
	}
	return nil
}

func (s *server) handleVEOStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	analyzer, err := veo.DefaultAnalyzer()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	paths, headers, icons := analyzer.ActiveRuleCounts()
	writeJSON(w, 200, map[string]any{"embedded": true, "upstream_commit": veo.UpstreamCommit,
		"fingerprint_rules": analyzer.RulesCount(), "directory_paths": len(veo.Dictionary()),
		"fingerprint_default": true, "directory_default": false,
		"features":          []string{"passive_fingerprint", "favicon_reuse", "active_path_header_icon_404", "recursive_directory", "custom_dictionary"},
		"active_path_rules": paths, "active_header_rules": headers, "icon_rules": icons, "recursive_depth_zero_unlimited": true})
}

func veoScopeHost(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "*."))
	if strings.Contains(value, "@") && !strings.Contains(value, "://") {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if strings.ContainsAny(host, " /\t\n") {
		return ""
	}
	return host
}

func veoScopePolicy(targets []string, scopes []core.ProjectScope, project bool) func(string) bool {
	var included, excluded []string
	exclusionPolicy := projectAutoJSPolicy{}
	exclusionPolicy.webScope = readProjectWebScope(scopes)
	for _, scope := range scopes {
		if scope.ScopeType == "exclude" {
			exclusionPolicy.excludes = append(exclusionPolicy.excludes, scope.Value)
		}
	}
	for _, target := range targets {
		if h := veoScopeHost(target); h != "" {
			included = append(included, h)
		}
	}
	var projectRoots []string
	for _, scope := range scopes {
		h := veoScopeHost(scope.Value)
		if h == "" {
			continue
		}
		if scope.ScopeType == "root_domain" {
			projectRoots = append(projectRoots, h)
		}
		if scope.ScopeType == "exclude" && !strings.ContainsAny(scope.Value, ":/") {
			excluded = append(excluded, h)
		}
	}
	matches := func(host string, roots []string) bool {
		for _, root := range roots {
			if host == root || (net.ParseIP(root) == nil && strings.HasSuffix(host, "."+root)) {
				return true
			}
		}
		return false
	}
	return func(raw string) bool {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return false
		}
		h := veoScopeHost(raw)
		return h != "" && matches(h, included) && !matches(h, excluded) && !exclusionPolicy.excluded(raw) && (!project || matches(h, projectRoots))
	}
}

func (s *server) runScopedVEODirectories(ctx context.Context, entry *runEntry, targets []string, assets []*models.Asset, concurrency int, fingerprint string) ([]*models.Asset, error) {
	return s.runScopedVEOStage(ctx, entry, targets, assets, concurrency, fingerprint, false)
}

func (s *server) runScopedVEOStage(ctx context.Context, entry *runEntry, targets []string, assets []*models.Asset, concurrency int, fingerprint string, active bool) ([]*models.Asset, error) {
	stage := "veo-dir"
	if active {
		stage = "veo-active"
	}
	start := time.Now()
	entry.appendEvent(runner.SourceEvent{Source: stage + "[batch]", Phase: "start"})
	entry.mu.Lock()
	entry.CurrentTarget = stage
	entry.mu.Unlock()
	var scopes []core.ProjectScope
	var err error
	if entry.Request.ProjectID > 0 {
		scopes, err = core.ListProjectScopes(entry.Request.ProjectID)
	}
	if err != nil {
		entry.appendEvent(runner.SourceEvent{Source: stage + "[batch]", Phase: "done", Err: err.Error()})
		return nil, err
	}
	policy := veoScopePolicy(targets, scopes, entry.Request.ProjectID > 0)
	var inputs []string
	for _, asset := range assets {
		if asset == nil || (asset.Source != "httpx" && asset.Source != "veo-active") {
			continue
		}
		if status, _ := strconv.Atoi(asset.Raw["status"]); status > 0 {
			inputs = append(inputs, asset.URL)
		}
	}
	origins := veo.Origins(inputs, policy)
	dictionary := veo.Dictionary()
	if !active {
		dictionary, err = veo.BuildDictionary(entry.Request.VEOWordlist, entry.Request.VEODictMode)
	}
	if err != nil {
		entry.appendEvent(runner.SourceEvent{Source: stage + "[batch]", Phase: "done", Err: err.Error()})
		return nil, err
	}
	identity := append([]string{veo.UpstreamCommit, "extended-v1", strconv.FormatBool(entry.Request.veoFingerprintEnabled()), strings.Join(dictionary, "\n"),
		strconv.FormatBool(entry.Request.VEORecursive), strconv.Itoa(entry.Request.VEODepth)}, origins...)
	stageFP := activeStageFingerprint(fingerprint, stage, identity)
	key := activeStageKey(stage, "batch")
	if state, ok := s.loadStageCheckpoint(entry.ID)[key]; ok && state.Fingerprint == stageFP && (state.Status == "success" || state.Status == "empty") {
		previous := s.loadStageCheckpointAssets(entry.ID, key)
		entry.appendEvent(runner.SourceEvent{Source: stage + "[batch]", Phase: "done", Count: len(previous), Cached: true})
		return previous, nil
	}
	cfg := veo.Config{Concurrency: clampConc(concurrency, 1, 100), Timeout: 8 * time.Second, AllowURL: policy, Fingerprint: entry.Request.veoFingerprintEnabled(),
		Dictionary: dictionary, Recursive: entry.Request.VEORecursive, MaxDepth: entry.Request.VEODepth}
	var report veo.Report
	if active {
		analyzer, loadErr := veo.DefaultAnalyzer()
		if loadErr != nil {
			err = loadErr
		} else {
			report, err = analyzer.Probe(ctx, origins, cfg)
		}
	} else {
		report, err = veo.Scan(ctx, origins, cfg)
	}
	message := ""
	if err != nil {
		message = fmt.Sprintf("%s: %v", stage, err)
	}
	entry.appendEvent(runner.SourceEvent{Source: stage + "[batch]", Phase: "done", Count: len(report.Assets), Dur: time.Since(start), Err: message})
	s.saveStageCheckpoint(entry, key, stage, "batch", stageFP, len(report.Assets), message, report.Assets)
	return report.Assets, err
}

// Enrich existing web assets instead of losing the later fingerprint findings
// when the session's normal deduplication keeps the first HTTP result.
func mergeVEOAssets(existing, incoming []*models.Asset) []*models.Asset {
	byURL := map[string]*models.Asset{}
	for _, asset := range existing {
		if asset != nil && asset.URL != "" {
			byURL[strings.TrimRight(asset.URL, "/")] = asset
		}
	}
	for _, asset := range incoming {
		if asset == nil {
			continue
		}
		key := strings.TrimRight(asset.URL, "/")
		if previous := byURL[key]; previous != nil {
			for _, product := range asset.Products {
				found := false
				for _, old := range previous.Products {
					if strings.EqualFold(old, product) {
						found = true
						break
					}
				}
				if !found {
					previous.Products = append(previous.Products, product)
				}
			}
			if previous.Raw == nil {
				previous.Raw = map[string]string{}
			}
			previous.Raw["veo_active_products"] = strings.Join(asset.Products, ",")
			previous.Raw["veo_evidence"] = asset.Raw["veo_evidence"]
			previous.Tags = append(previous.Tags, "veo-active")
		} else {
			existing = append(existing, asset)
			byURL[key] = asset
		}
	}
	return existing
}
