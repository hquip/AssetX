package jscrawl

import (
	"net/url"
	"path"
	"strings"
)

// RecursivePath detects a repeated directory cycle, not a page/depth budget.
// Normal deep paths and query pagination remain unlimited when configured as 0.
func RecursivePath(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	// Some fallback pages alternate the same directory names in a nonperiodic
	// order (styles/js/styles/styles/js/js). A periodic-only check misses them.
	for start := 0; start+8 < len(parts); start++ {
		counts := map[string]int{}
		for _, part := range parts[start : start+8] {
			counts[part]++
		}
		if len(counts) <= 2 && counts[""] == 0 {
			return true
		}
	}
	for width := 1; width*4 <= len(parts); width++ {
		for start := 0; start+width*4 <= len(parts); start++ {
			match := true
			for offset := width; offset < width*4; offset++ {
				if parts[start+offset] == "" || parts[start+offset] != parts[start+offset%width] {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// ExpansionStopReason retains the observation but prevents error/fallback
// HTML from manufacturing infinitely deeper relative script/style paths.
func ExpansionStopReason(page *Page) string {
	if page == nil || page.Historical {
		return ""
	}
	if page.CrawlStopReason != "" {
		return page.CrawlStopReason
	}
	if page.Err != "" || page.Status >= 400 {
		return "http_error"
	}
	if RecursivePath(page.URL) {
		return "recursive_directory_cycle"
	}
	u, err := url.Parse(page.URL)
	if err == nil && (page.BodyIsHTML || strings.Contains(strings.ToLower(page.ContentType), "html")) {
		switch strings.ToLower(path.Ext(u.Path)) {
		case ".js", ".mjs", ".cjs", ".css", ".map":
			return "html_instead_of_resource"
		}
	}
	return ""
}

// ResumeCompactor drops duplicate fallback *analysis*, never stored records.
// Unique findings remain on the first response per origin/body/reason; noise
// aliases are represented by small observations, without replaying references.
type ResumeCompactor struct {
	seen    map[string]bool
	strings map[string]string
	matches map[Match]*Match
}

func (g *ResumeCompactor) Compact(checkpoint *PageCheckpoint) {
	g.shareAnalysis(checkpoint)
	page := checkpoint.Page
	reason := ExpansionStopReason(page)
	if reason == "" {
		return
	}
	page.CrawlStopReason = reason
	page.References = nil
	page.ResourceReferences = nil
	u, err := url.Parse(page.URL)
	if err != nil || page.BodySHA256 == "" {
		return
	}
	if g.seen == nil {
		g.seen = map[string]bool{}
	}
	key := u.Scheme + "://" + u.Host + "\x00" + page.BodySHA256 + "\x00" + reason
	if !g.seen[key] {
		g.seen[key] = true
		return
	}
	// Evidence already retained on an identical response. The complete original
	// checkpoint remains in SQLite and is never modified by resume compaction.
	page.Matches = nil
	page.HaEMatches = nil
	page.Discoveries = nil
	page.APIDocuments = nil
	page.RuntimeEndpoints = nil
	checkpoint.InlineScripts = nil
	checkpoint.Forms = nil
	checkpoint.SourceMaps = nil
	checkpoint.SourceMapMatches = nil
	checkpoint.Parameters = nil
	checkpoint.WebSockets = nil
}
