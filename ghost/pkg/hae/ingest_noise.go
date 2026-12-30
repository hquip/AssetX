package hae

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// JS string extraction can turn encoded content into multi-kilobyte fake
// hostnames. These cannot resolve under DNS length rules. Keep the original
// crawl evidence, but do not publish the artifact as an Internet asset.
func invalidJSAssetHostname(asset IngestAsset) bool {
	extra, ok := asset.Extra.(map[string]any)
	if !ok || (extra["collector"] != "ghost-jscrawl" && extra["historical"] != true) {
		return false
	}
	if asset.Type != "web" && asset.Type != "other" {
		return false
	}
	parsed, err := url.Parse(asset.URL)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	host := strings.TrimSuffix(parsed.Hostname(), ".")
	if net.ParseIP(host) != nil {
		return false
	}
	ascii, err := idna.ToASCII(host)
	if err != nil {
		return false
	}
	host = ascii
	if len(host) > 253 {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 {
			return true
		}
	}
	return false
}

func ingestTaskWithNoise(task *IngestTask, count int) *IngestTask {
	if task == nil || count == 0 {
		return task
	}
	copyTask := *task
	raw := map[string]any{}
	if previous, ok := task.Raw.(map[string]any); ok {
		for key, value := range previous {
			raw[key] = value
		}
	}
	raw["collector_noise_skipped"] = count
	raw["collector_noise_reason"] = "JS hostname exceeds DNS length limits"
	raw["collector_evidence_preserved"] = true
	copyTask.Raw = raw
	return &copyTask
}
