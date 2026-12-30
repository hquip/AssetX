package jscrawl

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/hquip/agent_ai/pkg/hae"
)

func looksLikeHTMLDocument(body string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(body))
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html") ||
		(strings.Contains(trimmed[:minStringLen(len(trimmed), 512)], "<head") && strings.Contains(trimmed[:minStringLen(len(trimmed), 512)], "<script"))
}

func minStringLen(length, max int) int {
	if length < max {
		return length
	}
	return max
}

// scanInlineScripts extracts executable inline script blocks from an HTML
// page. The HTML page itself is already scanned by fetchAndScan; this pass
// adds per-block provenance and scoring while reusing the same builtin/HaE
// detectors. Source text is never retained in the returned records.
func (c *crawler) scanInlineScripts(page *Page, body string) []*InlineScript {
	if c == nil || c.cfg == nil || page == nil || strings.TrimSpace(body) == "" {
		return nil
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil
	}
	out := make([]*InlineScript, 0, 4)
	doc.Find("script").EachWithBreak(func(_ int, selection *goquery.Selection) bool {
		if c.cfg.MaxInlineScripts > 0 && len(out) >= c.cfg.MaxInlineScripts {
			return false
		}
		// A script with src is an external resource and is represented by its
		// own fetched Page when it is in scope.
		if _, exists := selection.Attr("src"); exists {
			return true
		}
		typeName, executable := inlineScriptType(selection.AttrOr("type", ""))
		if !executable {
			return true
		}
		source := selection.Text()
		if strings.TrimSpace(source) == "" {
			return true
		}
		// The parent response is already bounded by MaxBodyBytes. Keep an
		// additional per-block slice operation so a single script cannot
		// dominate the scan if the page contains many blocks.
		if max := c.cfg.MaxBodyBytes; max > 0 && int64(len(source)) > max {
			source = source[:max]
		}
		matches := scanBody(source)
		matches = append(matches, extractGraphQLOperations(source)...)
		if c.cfg.UseAST || enabled(c.cfg.DiscoverApplications) || enabled(c.cfg.ParseAPIDocs) {
			astMatches, items := extractJavaScriptIntelligence(fmt.Sprintf("%s#inline-%d", page.URL, len(out)), source, c.cfg.UseAST, enabled(c.cfg.DiscoverApplications) || enabled(c.cfg.ParseAPIDocs))
			matches = mergeInlineMatches(matches, astMatches)
			for _, item := range items {
				if c.wantsDiscovery(item) {
					page.Discoveries = appendDiscovery(page.Discoveries, item)
				}
			}
		}
		var haeMatches []hae.Match
		if c.cfg.HaE != nil {
			reqLine, reqHeader := haeRequest(page.URL, c.cfg)
			haeMatches = c.cfg.HaE.Apply(hae.Message{
				RequestLine: reqLine, RequestHeader: reqHeader,
				ResponseLine:   fmt.Sprintf("HTTP/1.1 %d", page.Status),
				ResponseHeader: "Content-Type: " + page.ContentType,
				ResponseBody:   source,
			})
			for _, match := range haeMatches {
				if !hasHaEMatch(page.HaEMatches, match) {
					page.HaEMatches = append(page.HaEMatches, match)
				}
			}
		}
		// Fold block findings into the page-level result. The page was
		// scanned once already, so appendUniqueMatch avoids duplicate regex
		// hits while preserving AST attribution where it adds new evidence.
		for _, match := range matches {
			page.Matches = appendUniqueMatch(page.Matches, match)
		}
		endpointCount, secretCount := 0, 0
		seenEndpoints := make(map[string]struct{})
		for _, match := range matches {
			if match == nil {
				continue
			}
			switch match.Type {
			case "endpoint":
				seenEndpoints[match.Value] = struct{}{}
			case "secret":
				secretCount++
			}
		}
		endpointCount = len(seenEndpoints)
		score, reasons := scoreInlineScript(typeName, endpointCount, secretCount, len(haeMatches))
		index := len(out)
		out = append(out, &InlineScript{
			PageURL: page.URL, Index: index, Type: typeName,
			BodyLen: len(source), BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source))),
			EndpointCount: endpointCount, BuiltinMatches: len(matches), HaEMatches: len(haeMatches),
			IsKey: score >= keyJavaScriptScoreThreshold, KeyScore: score, Reasons: reasons,
		})
		return true
	})
	return out
}

func hasHaEMatch(existing []hae.Match, candidate hae.Match) bool {
	for _, match := range existing {
		if match.RuleKey == candidate.RuleKey && match.Name == candidate.Name &&
			match.Group == candidate.Group && match.MatchedValue == candidate.MatchedValue {
			return true
		}
	}
	return false
}

func mergeInlineMatches(base, extra []*Match) []*Match {
	for _, match := range extra {
		base = appendUniqueMatch(base, match)
	}
	return base
}

// inlineScriptType recognizes executable JavaScript MIME types and excludes
// JSON-LD, import maps, templates and other data-bearing script tags.
func inlineScriptType(raw string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" || t == "text/javascript" || t == "application/javascript" ||
		t == "application/ecmascript" || t == "text/ecmascript" || t == "module" {
		if t == "module" {
			return "module", true
		}
		return "classic", true
	}
	// Vendor JavaScript types such as application/x-javascript are still
	// executable, while +json/+xml types are deliberately ignored.
	if strings.Contains(t, "javascript") && !strings.Contains(t, "+json") && !strings.Contains(t, "+xml") {
		return t, true
	}
	return "", false
}

func scoreInlineScript(kind string, endpointCount, secretCount, haeCount int) (int, []string) {
	score := 0
	reasons := make([]string, 0, 5)
	if secretCount > 0 {
		score += 40 + minIntelligence((secretCount-1)*5, 10)
		reasons = append(reasons, "builtin_secret")
	}
	if endpointCount > 0 {
		score += minIntelligence(endpointCount*8, 28)
		reasons = append(reasons, "builtin_endpoints")
	}
	if haeCount > 0 {
		score += minIntelligence(haeCount*10, 25)
		reasons = append(reasons, "hae_matches")
	}
	if kind == "module" {
		score += 5
		reasons = append(reasons, "module_script")
	}
	return score, reasons
}
