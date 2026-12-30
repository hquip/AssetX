package core

import (
	"net"
	"net/url"
	"strings"

	"github.com/hquip/agent_ai/pkg/models"
)

// ReportAssetHostname reads the identity already present in one record for
// display and export. It does not infer names from certificates, change the
// stored asset, or add targets to collection jobs.
func ReportAssetHostname(asset *models.Asset) string {
	if asset == nil {
		return ""
	}
	for _, value := range []string{asset.Host, asset.URL, asset.Domain} {
		value = strings.TrimSpace(value)
		if value == "" || strings.ContainsAny(value, "@* \t\r\n") {
			continue
		}
		if !strings.Contains(value, "://") {
			value = "//" + value
		}
		parsed, err := url.Parse(value)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimRight(parsed.Hostname(), "."))
		if net.ParseIP(host) != nil || host == "" || !strings.Contains(host, ".") {
			continue
		}
		valid := true
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 {
				valid = false
				break
			}
			for _, char := range label {
				if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' || char == '_') {
					valid = false
					break
				}
			}
			if !valid {
				break
			}
		}
		if valid && len(host) <= 253 {
			return host
		}
	}
	return ""
}
