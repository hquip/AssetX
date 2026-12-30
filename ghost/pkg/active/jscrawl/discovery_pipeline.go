package jscrawl

import (
	"context"
	"fmt"
	"github.com/PuerkitoBio/goquery"
	"github.com/hquip/agent_ai/pkg/active/webcandidate"
	"net/url"
	"strings"
)

var apiDiscoveryPaths = []string{"/openapi.json", "/openapi.yaml", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/swagger-resources", "/swagger-ui/swagger-initializer.js"}

func (c *crawler) inspectPageDiscovery(page *Page, body string, isJS, isHTML bool) {
	title := ""
	if isHTML {
		if doc, err := goquery.NewDocumentFromReader(strings.NewReader(body)); err == nil {
			title = doc.Find("title").First().Text()
		}
	}
	page.ResponseAssessment = webcandidate.AssessResponse(page.Status, nil, []byte(body), title)
	if isJS && (c.cfg.UseAST || enabled(c.cfg.DiscoverApplications) || enabled(c.cfg.ParseAPIDocs)) {
		matches, items := extractJavaScriptIntelligence(page.URL, body, c.cfg.UseAST, enabled(c.cfg.DiscoverApplications) || enabled(c.cfg.ParseAPIDocs))
		for _, match := range matches {
			page.Matches = appendUniqueMatch(page.Matches, match)
		}
		for _, item := range items {
			if c.wantsDiscovery(item) {
				page.Discoveries = appendDiscovery(page.Discoveries, item)
			}
		}
	}
	if isHTML {
		c.discoverHTMLApplications(page, body)
	}
	if enabled(c.cfg.ParseAPIDocs) {
		document, err := parseAPIDocument(page.URL, []byte(body))
		if err != nil {
			page.DiscoveryErrors = append(page.DiscoveryErrors, err.Error())
		}
		if document != nil {
			page.APIDocuments = append(page.APIDocuments, document)
			for _, item := range apiDocumentDiscoveries(document) {
				page.Discoveries = appendDiscovery(page.Discoveries, item)
			}
			for _, operation := range document.Operations {
				page.Matches = appendUniqueMatch(page.Matches, &Match{Type: "endpoint", Rule: "openapi_operation", Value: operation.URL, Method: operation.Method, Severity: "info"})
			}
		}
		for _, item := range apiConfigDiscoveries(page.URL, []byte(body)) {
			page.Discoveries = appendDiscovery(page.Discoveries, item)
		}
	}
	c.classifyDiscoveries(page.Discoveries)
}

// Auxiliary document GETs share the crawl's page budget, context and URL dedup.
// Document operations are metadata and never enter the HTTP request queue.
func (c *crawler) discoverAPIDocuments(ctx context.Context) {
	if !enabled(c.cfg.ParseAPIDocs) || ctx.Err() != nil {
		return
	}
	origins := map[string]bool{}
	c.mu.Lock()
	for _, page := range c.pages {
		if page == nil || page.Historical {
			continue
		}
		u, err := url.Parse(page.URL)
		if err == nil && u.Host != "" {
			u.Path = "/"
			u.RawPath = ""
			u.RawQuery = ""
			u.Fragment = ""
			if c.discoveryInScope(u.String()) {
				origins[strings.TrimSuffix(u.String(), "/")] = true
			}
		}
	}
	c.mu.Unlock()
	for _, origin := range sortedBooleanKeys(origins) {
		for _, path := range apiDiscoveryPaths {
			if ctx.Err() != nil {
				return
			}
			target := origin + path
			if c.discoveryInScope(target) {
				c.enqueue(ctx, target, "api-docs", 0)
			}
		}
	}
	c.wg.Wait()
}

func sourceMapDiscovery(info *SourceMapInfo, sourceIndex int, source string, useAST, discover bool) ([]*Match, []*ApplicationDiscovery) {
	origin := fmt.Sprintf("%s#source-%d", info.URL, sourceIndex)
	return extractJavaScriptIntelligence(origin, source, useAST, discover)
}
