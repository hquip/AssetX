package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/subdomain"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

func withinDNSRoot(host, root string) bool { return host == root || strings.HasSuffix(host, "."+root) }

type dnsBruteExecutor func(context.Context, string, subdomain.Config) ([]*subdomain.Result, error)

// Use only submitted domain boundaries. A delegated *.service.example scope
// must not expand to its parent domain or unrelated certificate siblings.
func scopedDNSRoots(targets []string, scopes []core.ProjectScope, requireScopes bool) ([]string, []string, error) {
	var allowed, excluded []string
	for _, scope := range scopes {
		value := core.SanitizeRootDomain(strings.TrimPrefix(strings.TrimSpace(scope.Value), "*."))
		if value == "" || net.ParseIP(value) != nil {
			continue
		}
		if scope.ScopeType == "root_domain" {
			allowed = append(allowed, value)
		}
		if scope.ScopeType == "exclude" {
			excluded = append(excluded, value)
		}
	}
	var roots []string
	seen := map[string]bool{}
	for _, target := range targets {
		if strings.Contains(target, "@") {
			continue
		}
		root := core.SanitizeRootDomain(strings.TrimPrefix(strings.TrimSpace(target), "*."))
		if root == "" || net.ParseIP(root) != nil {
			continue
		}
		if requireScopes {
			matched := false
			for _, scope := range allowed {
				if withinDNSRoot(root, scope) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, nil, fmt.Errorf("DNS target %s is outside the project's root-domain scopes", root)
			}
		}
		blocked := false
		for _, scope := range excluded {
			if withinDNSRoot(root, scope) {
				blocked = true
				break
			}
		}
		if !blocked && !seen[root] {
			roots = append(roots, root)
			seen[root] = true
		}
	}
	if len(roots) == 0 {
		return nil, nil, fmt.Errorf("DNS dictionary discovery requires an included root-domain target")
	}
	return roots, excluded, nil
}

func (s *server) runScopedDNSBrute(ctx context.Context, entry *runEntry, roots, excluded []string, wordlist string, concurrency int, fingerprint string) ([]*models.Asset, error) {
	var assets []*models.Asset
	var failures []error
	completed := s.loadStageCheckpoint(entry.ID)
	for _, root := range roots {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err())
			break
		}
		key := activeStageKey("dnsbrute", root)
		stageFP := activeStageFingerprint(fingerprint, "dnsbrute", append([]string{root, wordlist}, excluded...))
		entry.appendEvent(runner.SourceEvent{Source: "dnsbrute[" + root + "]", Phase: "start"})
		if state, ok := completed[key]; ok && state.Fingerprint == stageFP && (state.Status == "success" || state.Status == "empty") {
			previous := s.loadStageCheckpointAssets(entry.ID, key)
			assets = append(assets, previous...)
			entry.appendEvent(runner.SourceEvent{Source: "dnsbrute[" + root + "]", Phase: "done", Count: len(previous), Cached: true})
			continue
		}
		entry.mu.Lock()
		entry.CurrentTarget = "dnsbrute:" + root
		entry.mu.Unlock()
		start := time.Now()
		cfg := subdomain.Config{WordlistPath: wordlist, Resolvers: chainDNSServers(ctx), UseSystemResolver: len(chainDNSServers(ctx)) == 0,
			Concurrency: clampConc(concurrency, 1, 100), Timeout: 5 * time.Second, RetryPerQuery: 1, IncludeRoot: true, ExcludeDomains: excluded}
		var results []*subdomain.Result
		var err error
		if s.dnsBruteLookup != nil {
			results, err = s.dnsBruteLookup(ctx, root, cfg)
		} else {
			results, err = subdomain.New(cfg).Run(ctx, root, nil)
		}
		batch := make([]*models.Asset, 0, len(results))
		for _, result := range results {
			if result != nil {
				asset := result.ToAsset()
				asset.Tags = append(asset.Tags, "dns-discovery")
				batch = append(batch, asset)
			}
		}
		message := ""
		if err != nil {
			message = err.Error()
			failures = append(failures, fmt.Errorf("DNS discovery %s: %w", root, err))
		}
		entry.appendEvent(runner.SourceEvent{Source: "dnsbrute[" + root + "]", Phase: "done", Count: len(batch), Dur: time.Since(start), Err: message})
		s.saveStageCheckpoint(entry, key, "dnsbrute", root, stageFP, len(batch), message, batch)
		assets = append(assets, batch...)
	}
	return assets, errors.Join(failures...)
}
