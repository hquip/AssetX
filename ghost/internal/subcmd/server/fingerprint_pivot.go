package server

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/pivot"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/engine/fofa"
	"github.com/hquip/agent_ai/pkg/engine/hunter"
	"github.com/hquip/agent_ai/pkg/engine/shodan"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

func (s *server) pivotEngine(provider string, task *runner.Config) engine.Engine {
	if task == nil {
		return nil
	}
	settings, _ := task.SourceConfigs[provider].(map[string]any)
	var keys []string
	addKey := func(key string) {
		if key = strings.TrimSpace(key); key != "" {
			keys = append(keys, key)
		}
	}
	key, _ := settings["key"].(string)
	addKey(key)
	switch list := settings["keys"].(type) {
	case []string:
		for _, key := range list {
			addKey(key)
		}
	case []any:
		for _, item := range list {
			if key, ok := item.(string); ok {
				addKey(key)
			}
		}
	}
	if len(keys) == 0 {
		return nil
	}
	var instance engine.Engine
	switch provider {
	case "fofa":
		value := fofa.NewFOFA()
		value.SetStateDir("")
		instance = value
	case "shodan":
		value := shodan.NewShodan()
		value.SetStateDir("")
		instance = value
	case "hunter":
		value := hunter.NewHunter()
		value.SetStateDir("")
		instance = value
	default:
		return nil
	}
	instance.SetKeys(keys)
	instance.SetTimeout(20 * time.Second)
	proxy := task.Proxy
	if custom, _ := settings["proxy"].(string); custom != "" {
		proxy = custom
	}
	instance.SetProxy(proxy)
	return instance
}

func pivotAssetURL(asset *models.Asset) string {
	return pivot.AssetURL(asset)
}

func (s *server) runFingerprintPivots(ctx context.Context, entry *runEntry, targets []string, assets []*models.Asset, task *runner.Config) ([]*models.Asset, error) {
	var scopes []core.ProjectScope
	var err error
	if entry.ProjectID > 0 {
		scopes, err = core.ListProjectScopes(entry.ProjectID)
		if err != nil {
			return nil, err
		}
	}
	// The shared policy parses scope values as URLs. Bracket bare IPv6
	// addresses before handing them to that parser, including project scopes.
	scopeValue := func(value string) string {
		if root := pivot.ValidRoot(value); root != "" {
			return pivotAssetURL(&models.Asset{Host: root})
		}
		return value
	}
	policyTargets := make([]string, len(targets))
	for i, target := range targets {
		policyTargets[i] = scopeValue(target)
	}
	for i := range scopes {
		scopes[i].Value = scopeValue(scopes[i].Value)
	}
	policy := veoScopePolicy(policyTargets, scopes, entry.ProjectID > 0)
	var roots []string
	rootSeen := map[string]bool{}
	for _, target := range targets {
		root := pivot.ValidRoot(target)
		if root != "" && !rootSeen[root] && policy(pivotAssetURL(&models.Asset{Host: root})) {
			roots = append(roots, root)
			rootSeen[root] = true
		}
	}
	providers := entry.Request.PivotProviders
	if len(providers) == 0 {
		providers = []string{"fofa", "shodan", "hunter"}
	}
	instances := map[string]engine.Engine{}
	var available []string
	for _, provider := range providers {
		if s.pivotLookup != nil {
			available = append(available, provider)
			continue
		}
		if instance := s.pivotEngine(provider, task); instance != nil {
			instances[provider] = instance
			available = append(available, provider)
		} else {
			entry.appendEvent(runner.SourceEvent{Source: "fingerprint-pivot[" + provider + "]", Phase: "done", Status: "skipped", Reason: "provider_not_configured"})
		}
	}
	queries := pivot.Plan(assets, roots, available)
	entry.mu.Lock()
	entry.Total += len(queries)
	entry.mu.Unlock()
	completed := s.loadStageCheckpoint(entry.ID)
	lookup := s.pivotLookup
	if lookup == nil {
		lookup = func(ctx context.Context, query pivot.Query) ([]*models.Asset, error) {
			return instances[query.Provider].Search(ctx, query.Query, engine.WithMaxTotal(entry.Request.MaxAssets))
		}
	}
	var results []*models.Asset
	for _, query := range queries {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		key := activeStageKey("fingerprint-pivot", query.ID)
		fingerprint := activeStageFingerprint(task.ConfigFingerprint, "fingerprint-pivot", []string{query.Query, query.Provider})
		name := "fingerprint-pivot[" + query.Provider + ":" + query.Kind + "]"
		entry.appendEvent(runner.SourceEvent{Source: name, Phase: "start"})
		if state, ok := completed[key]; ok && state.Fingerprint == fingerprint && (state.Status == "success" || state.Status == "empty") {
			prior := s.loadStageCheckpointAssets(entry.ID, key)
			prior = pivot.FilterResults(prior, query, policy)
			results = append(results, prior...)
			entry.appendEvent(runner.SourceEvent{Source: name, Phase: "done", Count: len(prior), Cached: true})
			continue
		}
		start := time.Now()
		batch, searchErr := pivot.Lookup(ctx, query, lookup, policy)
		message := ""
		if searchErr != nil {
			message = fmt.Sprintf("%s fingerprint lookup failed; check provider availability, account permissions or quota", query.Provider)
		}
		entry.appendEvent(runner.SourceEvent{Source: name, Phase: "done", Count: len(batch), Dur: time.Since(start), Err: message})
		s.saveStageCheckpoint(entry, key, "fingerprint-pivot", query.ID, fingerprint, len(batch), message, batch)
		results = append(results, batch...)
	}
	return results, nil
}

func uniqueReconAssets(existing, incoming []*models.Asset) ([]*models.Asset, []string) {
	identity := func(asset *models.Asset) string {
		if asset.URL != "" {
			return "url:" + strings.TrimRight(asset.URL, "/")
		}
		return asset.Key()
	}
	known := map[string]bool{}
	for _, asset := range existing {
		if asset != nil {
			known[identity(asset)] = true
		}
	}
	var fresh []*models.Asset
	var probes []string
	for _, asset := range incoming {
		if asset == nil || known[identity(asset)] {
			continue
		}
		known[identity(asset)] = true
		fresh = append(fresh, asset)
		if address := pivotAssetURL(asset); address != "" {
			if parsed, err := url.Parse(address); err == nil && parsed.Hostname() != "" {
				probes = append(probes, address)
			}
		}
	}
	return fresh, probes
}
