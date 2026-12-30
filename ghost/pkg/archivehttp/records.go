package archivehttp

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source/historicalurl"
)

func Identity(provider, raw, digest, stamp string) string {
	value := provider + "\x00" + raw + "\x00" + strings.ToLower(digest)
	if digest == "" || digest == "-" {
		value += "\x00" + stamp
	}
	return fmt.Sprintf("archive:%x", sha256.Sum256([]byte(value)))
}

func Host(target string) string {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			target = u.Hostname()
		}
	}
	return strings.Trim(strings.TrimPrefix(strings.ToLower(target), "*."), ".")
}
func InScope(raw, root string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := Host(u.Hostname())
	root = Host(root)
	return host == root || net.ParseIP(root) == nil && strings.HasSuffix(host, "."+root)
}
func Record(raw, provider, stamp, mime, digest string, status int) *models.Asset {
	d := historicalurl.Classify(historicalurl.Candidate{URL: raw, MIMEType: mime, StatusCode: status, Timestamp: stamp, Digest: digest})
	for _, r := range d.Reasons {
		switch r {
		case historicalurl.ReasonInvalidURL, historicalurl.ReasonImageResource, historicalurl.ReasonStylesheetResource, historicalurl.ReasonFontResource, historicalurl.ReasonMediaResource, historicalurl.ReasonBinaryResource, historicalurl.ReasonAdvertisingOrAnalytics, historicalurl.ReasonPublicLibrary:
			return nil
		}
	}
	a := models.NewAsset().WithURL(raw).WithSource(provider).WithTags("historical", "historical-path", provider).WithRaw("dedup_key", "url").WithRaw("archive_provider", provider).WithRaw("timestamp", stamp).WithRaw("mimetype", mime).WithRaw("statuscode", strconv.Itoa(status)).WithRaw("digest", digest).WithRaw("historical_canonical_url", d.CanonicalURL).WithRaw("historical_category", string(d.Category)).WithRaw("historical_score", strconv.Itoa(d.Score))
	a.WithRaw("dedup_key", Identity(provider, raw, digest, stamp))
	if strings.Contains(strings.ToLower(mime), "html") && d.Category == historicalurl.CategoryNoise {
		a.WithRaw("historical_category", "html")
	}
	if at, err := time.Parse("20060102150405", stamp); err == nil {
		a.WithRaw("archived_at", at.UTC().Format(time.RFC3339)).WithUpdateTime(at.UTC().Format(time.RFC3339))
	}
	if d.Keep {
		a.WithTags("high-value")
	}
	a.PopulateURLIdentity()
	a.Normalize()
	return a
}
