package server

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

func reconJSAsset(page *jscrawl.Page) *models.Asset {
	parsed, err := url.Parse(page.URL)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil
	}
	asset := models.NewAsset()
	asset.URL = page.URL
	asset.Host = parsed.Hostname()
	asset.Domain = parsed.Hostname()
	asset.Protocol = parsed.Scheme
	asset.Source = "recon-js"
	if parsed.Scheme == "https" {
		asset.Port = 443
	} else {
		asset.Port = 80
	}
	if parsed.Port() != "" {
		asset.Port, _ = strconv.Atoi(parsed.Port())
	}
	asset.Raw = map[string]string{"dedup_key": "url", "status": strconv.Itoa(page.Status), "body_sha256": page.BodySHA256}
	var scripts []string
	for _, reference := range page.References {
		if strings.Contains(strings.SplitN(reference, "?", 2)[0], ".js") {
			scripts = append(scripts, reference)
		}
	}
	asset.Raw["javascript_paths"] = strings.Join(scripts, "\n")
	return asset
}

func (s *server) runReconExpansion(ctx context.Context, entry *runEntry, targets []string, assets []*models.Asset, task *runner.Config) ([]*models.Asset, error) {
	request := entry.Request
	var scopes []core.ProjectScope
	var err error
	if entry.ProjectID > 0 {
		scopes, err = core.ListProjectScopes(entry.ProjectID)
		if err != nil {
			return assets, err
		}
	}
	policy := veoScopePolicy(targets, scopes, entry.ProjectID > 0)
	seenJS := map[string]bool{}
	seenDNS := map[string]bool{}
	for round := 0; ctx.Err() == nil; round++ {
		if !request.ReconLoop && round > 0 {
			break
		}
		if request.ReconLoop && request.ReconRounds > 0 && round >= request.ReconRounds {
			break
		}
		name := fmt.Sprintf("recon-round[%d]", round+1)
		entry.appendEvent(runner.SourceEvent{Source: name, Phase: "start"})
		start := time.Now()
		before := len(assets)
		var incoming []*models.Asset
		if request.FingerprintPivot {
			lookup, lookupErr := s.runFingerprintPivots(ctx, entry, targets, assets, task)
			incoming = append(incoming, lookup...)
			if lookupErr != nil {
				return assets, lookupErr
			}
		}
		if request.ReconLoop && request.AutoJS && entry.ProjectID > 0 {
			var seeds []string
			for _, asset := range assets {
				if asset == nil || asset.Source != "httpx" || asset.Raw["js_candidate"] != "true" {
					continue
				}
				seed := canonicalAutoJSURL(asset.URL)
				if seed != "" && !seenJS[seed] && policy(seed) {
					seenJS[seed] = true
					seeds = append(seeds, seed)
				}
			}
			if len(seeds) > 0 {
				feature := true
				followDocuments := false
				dynamic := request.DynamicJS
				body := jsIntelRunRequest{ProjectID: entry.ProjectID, Name: fmt.Sprintf("Recon %s round %d", entry.ID, round+1), jscrawlReq: jscrawlReq{Seeds: seeds, TimeoutSec: 12, Concurrency: clampConc(request.Concurrency, 8, 32),
					SameHostOnly: true, AllowExternalJS: true, FollowRedirects: true, FetchSourceMaps: true, UseAST: &feature, DiscoverApplications: &feature, ParseAPIDocs: &feature, FollowDiscovered: &feature, DynamicBrowser: &dynamic, Proxy: request.Proxy, FollowDocumentLinks: &followDocuments}}
				prepared, prepareErr := prepareJSIntelRun(body)
				if prepareErr == nil {
					run, created, saveErr := core.SaveProjectJSTriggeredRun(core.ProjectJSRun{ProjectID: entry.ProjectID, Name: body.Name, Seeds: prepared.seedsJSON, Config: prepared.storedConfig, Status: "queued", Attempt: 1, Trigger: "auto_recon", SourceRunID: entry.ID, BatchIndex: round + 1})
					if saveErr == nil {
						var execution jsIntelExecutionResult
						var executeErr error
						if created {
							execution, executeErr = s.executeJSIntelRun(ctx, run, prepared)
						} else {
							execution, executeErr = waitReconJSResult(ctx, run)
						}
						if executeErr != nil {
							return assets, executeErr
						}
						entry.mu.Lock()
						entry.AutoJSRunID = run.ID
						entry.AutoJSSeeds += len(seeds)
						entry.mu.Unlock()
						for _, page := range execution.Result.Pages {
							if page.Status > 0 && policy(page.URL) {
								if asset := reconJSAsset(page); asset != nil {
									incoming = append(incoming, asset)
								}
							}
						}
						for _, discovery := range execution.Result.Discoveries {
							if discovery.InScope && policy(discovery.FollowURL) {
								asset := models.NewAsset().WithHost(discovery.Host).WithDomain(discovery.Host).WithURL(discovery.FollowURL).WithSource("recon-discovery")
								asset.Raw = map[string]string{"discovered_from": discovery.Source}
								incoming = append(incoming, asset)
							}
						}
					}
				}
			}
		}
		for _, asset := range assets {
			if asset != nil {
				for _, san := range asset.CertDomains {
					host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(san)), "*.")
					if host != "" && policy("https://"+host+"/") {
						candidate := models.NewAsset().WithHost(host).WithDomain(host).WithSource("recon-certificate")
						incoming = append(incoming, candidate)
					}
				}
			}
		}
		fresh, probes := uniqueReconAssets(assets, incoming)
		if request.ReconLoop && request.DNSBrute {
			var roots []string
			for _, asset := range fresh {
				host := veoScopeHost(pivotAssetURL(asset))
				if host != "" && !seenDNS[host] && policy("http://"+host+"/") {
					seenDNS[host] = true
					roots = append(roots, host)
				}
			}
			if len(roots) > 0 {
				var excluded []string
				for _, scope := range scopes {
					if scope.ScopeType == "exclude" {
						excluded = append(excluded, veoScopeHost(scope.Value))
					}
				}
				dns, dnsErr := s.runScopedDNSBrute(ctx, entry, roots, excluded, request.DNSWordlist, task.MaxConcurrency, task.ConfigFingerprint)
				if dnsErr != nil && ctx.Err() != nil {
					return assets, ctx.Err()
				}
				more, moreProbes := uniqueReconAssets(append(assets, fresh...), dns)
				fresh = append(fresh, more...)
				probes = append(probes, moreProbes...)
			}
		}
		assets = append(assets, fresh...)
		if len(probes) > 0 {
			prober := httpx.New(httpx.Config{Concurrency: clampConc(task.MaxConcurrency, 20, 100), Timeout: 8 * time.Second, FollowRedirects: true, SchemesAuto: true, FetchFavicon: true, ResolveDNS: true, VEOFingerprint: request.VEOFingerprint, AllowURL: policy})
			for _, result := range prober.Run(ctx, probes, nil) {
				if result.Status > 0 && policy(result.FinalURL) {
					asset := result.ToAsset()
					asset.Tags = append(asset.Tags, "recon-feedback")
					assets = mergeReconHTTP(assets, asset)
				}
			}
		}
		entry.appendEvent(runner.SourceEvent{Source: name, Phase: "done", Count: len(assets) - before, Dur: time.Since(start)})
		if len(fresh) == 0 {
			break
		}
	}
	return assets, ctx.Err()
}

func mergeReconHTTP(assets []*models.Asset, observed *models.Asset) []*models.Asset {
	for _, asset := range assets {
		if asset == nil || strings.TrimRight(asset.URL, "/") != strings.TrimRight(observed.URL, "/") {
			continue
		}
		if asset.Raw == nil {
			asset.Raw = map[string]string{}
		}
		if asset.Source != "httpx" {
			asset.Raw["discovered_by"] = asset.Source
		}
		asset.Source = "httpx"
		asset.Host = observed.Host
		asset.Port = observed.Port
		asset.Protocol = observed.Protocol
		asset.IP = observed.IP
		asset.Title = observed.Title
		asset.Server = observed.Server
		asset.FaviconHash = observed.FaviconHash
		asset.CertSubject = observed.CertSubject
		asset.CertIssuer = observed.CertIssuer
		asset.CertDomains = observed.CertDomains
		for key, value := range observed.Raw {
			asset.Raw[key] = value
		}
		asset.Products = append(asset.Products, observed.Products...)
		asset.Tags = append(asset.Tags, observed.Tags...)
		return assets
	}
	return append(assets, observed)
}
