package server

import (
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/models"
)

func (s *server) handleHistoryStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg := s.buildRunnerConfigOpts([]string{"wayback", "commoncrawl", "urlscan", "otx"}, 0, false)
	credentials := map[string]bool{}
	for _, name := range []string{"urlscan", "otx"} {
		options, _ := cfg.SourceConfigs[name].(map[string]any)
		credentials[name] = configHasCredential(options)
	}
	writeJSON(w, http.StatusOK, map[string]any{"embedded": true, "providers": []string{"wayback", "commoncrawl", "urlscan", "otx"}, "commoncrawl_all_indexes": true, "cursor_pagination": true, "scoped_js_resources": true, "historical_transports": []string{"wayback", "warc", "urlscan"}, "shared_page_cache": true, "provider_backoff": true, "archive_response_resume": true, "zero_limits_unlimited": true, "result_limits_default": 0, "configured_keys": credentials, "integration": "native Go adaptations of URLFinder and waymore core workflows"})
}

var urlscanArchivePath = regexp.MustCompile(`^/(dom/[a-fA-F0-9-]{36}|responses/[a-fA-F0-9]{64})/?$`)

func historicalLocation(asset *models.Asset) (jscrawl.HistoricalSnapshot, bool) {
	if isWaybackSource(asset.Source) {
		raw := validWaybackRawSnapshot(asset.Raw["snapshot_raw_url"])
		return jscrawl.HistoricalSnapshot{Provider: "wayback", SnapshotURL: raw}, raw != ""
	}
	if asset.Source == "urlscan" {
		parsed, err := url.Parse(asset.Raw["snapshot_raw_url"])
		if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "urlscan.io") || parsed.User != nil || !urlscanArchivePath.MatchString(parsed.Path) {
			return jscrawl.HistoricalSnapshot{}, false
		}
		parsed.RawQuery = ""
		parsed.Fragment = ""
		return jscrawl.HistoricalSnapshot{Provider: "urlscan", Transport: "urlscan", SnapshotURL: parsed.String()}, true
	}
	if asset.Source == "commoncrawl" {
		file := asset.Raw["warc_filename"]
		offset, e1 := strconv.ParseInt(asset.Raw["warc_offset"], 10, 64)
		length, e2 := strconv.ParseInt(asset.Raw["warc_length"], 10, 64)
		if !strings.HasPrefix(file, "crawl-data/") || path.Clean(file) != file || strings.Contains(file, "\\") || !strings.HasSuffix(file, ".warc.gz") || e1 != nil || e2 != nil || offset < 0 || length <= 0 || offset > int64(^uint64(0)>>1)-length {
			return jscrawl.HistoricalSnapshot{}, false
		}
		u := url.URL{Scheme: "https", Host: "data.commoncrawl.org", Path: "/" + file}
		return jscrawl.HistoricalSnapshot{Provider: "commoncrawl", Transport: "warc", SnapshotURL: u.String(), Offset: offset, Length: length}, true
	}
	return jscrawl.HistoricalSnapshot{}, false
}

func expandHistoricalSources(request *searchReq) {
	if !request.HistoricalDiscovery {
		return
	}
	seen := map[string]bool{}
	sources := []string{}
	for _, name := range append(append([]string{}, request.Sources...), "wayback", "commoncrawl", "urlscan", "otx") {
		if name != "" && !seen[name] {
			seen[name] = true
			sources = append(sources, name)
		}
	}
	request.Sources = sources
}

func filterHistoricalProjectAssets(target string, assets []*models.Asset, policy projectAutoJSPolicy) []*models.Asset {
	allowed := append([]string(nil), policy.roots...)
	if target != "" {
		allowed = append(allowed, target)
	}
	filtered := strictFilterTargets(allowed, assets)
	out := make([]*models.Asset, 0, len(filtered))
	for _, a := range filtered {
		value := a.URL
		if value == "" {
			value = a.Host
		}
		if !policy.excluded(value) {
			out = append(out, a)
		}
	}
	return out
}
