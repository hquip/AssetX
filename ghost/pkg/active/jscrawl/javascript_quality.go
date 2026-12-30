package jscrawl

import "strings"

// JavaScriptResponseIssue classifies fetched content, not a URL's name. An
// HTML response at app.js remains an HTTP observation, never a fetched bundle.
func JavaScriptResponseIssue(page *Page) string {
	if page == nil {
		return "missing_response"
	}
	ct := strings.ToLower(page.ContentType)
	if page.BodyIsHTML || strings.Contains(ct, "html") || page.CrawlStopReason == "html_instead_of_resource" {
		return "html_response"
	}
	if RecursivePath(page.URL) {
		return "recursive_path"
	}
	if page.Err != "" || (!page.Historical && page.Status >= 400) {
		return "fetch_failed"
	}
	for _, prefix := range []string{"text/css", "image/", "font/", "audio/", "video/", "application/pdf", "application/xml", "text/xml"} {
		if strings.Contains(ct, prefix) {
			return "non_javascript_response"
		}
	}
	return ""
}
