package assetx

import (
	"net/url"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/hae"
)

// FromHistoricalJSCrawl publishes archive evidence and derived URLs. The
// existing receiver supports `other` assets independently of live `web`
// assets, so historical content cannot overwrite current HTTP observations.
func FromHistoricalJSCrawl(result *jscrawl.Result, observedAt time.Time, allow func(string) bool) []hae.IngestAsset {
	if result == nil || allow == nil {
		return nil
	}
	var out []hae.IngestAsset
	for _, page := range result.Pages {
		if page == nil || !page.Historical || page.Err != "" || page.BodySHA256 == "" || !allow(page.URL) {
			continue
		}
		logical, err := url.Parse(page.URL)
		if err != nil || logical.Hostname() == "" || (logical.Scheme != "http" && logical.Scheme != "https") {
			continue
		}
		timestamp := observedAt.UTC().Format(time.RFC3339)
		if archived, err := time.Parse(time.RFC3339, page.ArchivedAt); err == nil {
			timestamp = archived.UTC().Format(time.RFC3339)
		}
		evidence := map[string]any{
			"archive_provider": page.Source,
			"historical":       true, "origin_url": page.URL, "snapshot_url": page.SnapshotURL,
			"archived_at": page.ArchivedAt, "archive_digest": page.ArchiveDigest,
			"archive_status_code": page.Status, "body_sha256": page.BodySHA256,
			"body_length": page.BodyLen, "retrieved_at": observedAt.UTC().Format(time.RFC3339),
			"current_state": "unverified", "collector": "ghost-historical-js",
		}
		makeAsset := func(address, kind string, extra map[string]any) hae.IngestAsset {
			parsed, _ := url.Parse(address)
			extra["history"] = evidence
			extra["historical"] = true
			extra["evidence_kind"] = kind
			return hae.IngestAsset{Type: "other", URL: address, Host: parsed.Hostname(), Domain: Scope("", parsed.Hostname()),
				Port: URLPort(parsed), Protocol: parsed.Scheme, Scope: Scope("", parsed.Hostname()), Risk: "info",
				Tags: []string{"historical", page.Source, "js-intel", kind}, FirstSeen: timestamp, LastSeen: timestamp, Extra: extra}
		}

		// Reuse the ordinary JS metadata contract, selecting this specific
		// version instead of letting a URL-keyed map pick another capture.
		one := &jscrawl.Result{Pages: []*jscrawl.Page{page}, SourceMaps: result.SourceMaps}
		for _, script := range result.JavaScript {
			if script != nil && script.URL == page.URL && script.BodySHA256 == page.BodySHA256 && script.ArchivedAt == page.ArchivedAt {
				one.JavaScript = append(one.JavaScript, script)
			}
		}
		extra := map[string]any{"page_source": page.Source, "content_type": page.ContentType}
		if converted := FromJSCrawl(one, observedAt); len(converted) > 0 {
			extra = converted[0].Extra.(map[string]any)
		}
		// Each library JS version carries its own archive provenance.
		if scripts, ok := extra["js_files"].([]any); ok {
			for _, value := range scripts {
				if script, ok := value.(map[string]any); ok {
					script["historical"] = true
					script["archived_at"] = page.ArchivedAt
					script["snapshot_url"] = page.SnapshotURL
					script["archive_digest"] = page.ArchiveDigest
				}
			}
		}
		out = append(out, makeAsset(page.URL, "historical-js", extra))

		seen := map[string]bool{page.URL: true}
		// Emit one record per path/entry. This also avoids the receiver's
		// per-record URL limit silently dropping large sets of routes.
		for _, route := range result.Routes {
			if route == nil || !historicalRouteFromPage(route, page.URL) || isNoiseExternalRoute(route) || isStaticAssetURL(route.Value) {
				continue
			}
			address := historicalRouteURL(page.URL, route.Value)
			if address == "" || !allow(address) || seen[address] {
				continue
			}
			seen[address] = true
			out = append(out, makeAsset(address, "historical-route", map[string]any{
				"route": routeForAssetX(route, page.URL), "path_template": strings.ContainsAny(route.Value, "{}") || strings.Contains(route.Value, "/:"),
			}))
		}
		for _, discovery := range page.Discoveries {
			if discovery == nil || !discovery.InScope {
				continue
			}
			address := historicalRouteURL(page.URL, discovery.URL)
			if address == "" || !allow(address) || seen[address] {
				continue
			}
			seen[address] = true
			out = append(out, makeAsset(address, "historical-entry", map[string]any{"application_discovery": discovery}))
		}
	}
	return out
}

func historicalRouteFromPage(route *jscrawl.Route, pageURL string) bool {
	for _, source := range route.Sources {
		if source == pageURL || strings.HasPrefix(source, pageURL+"#") {
			return true
		}
	}
	return false
}

func historicalRouteURL(source, value string) string {
	base, baseErr := url.Parse(source)
	ref, refErr := url.Parse(strings.TrimSpace(value))
	if baseErr != nil || refErr != nil || value == "" {
		return ""
	}
	// An unresolved dynamic origin is not a usable asset identity.
	if strings.HasPrefix(value, "{var}") {
		return ""
	}
	resolved := base.ResolveReference(ref)
	if resolved.Hostname() == "" || (resolved.Scheme != "http" && resolved.Scheme != "https") {
		return ""
	}
	resolved.User = nil
	resolved.Fragment = ""
	resolved.RawQuery = ""
	return resolved.String()
}
