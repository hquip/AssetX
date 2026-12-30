package jscrawl

import (
	"context"
	"net"
	"net/url"
	"sort"
	"strings"
)

// ApplicationDiscovery records a URL and its semantic provenance, not ownership.
type ApplicationDiscovery struct {
	URL         string `json:"url"`
	Host        string `json:"host"`
	Source      string `json:"source"`
	Kind        string `json:"kind"`
	Environment string `json:"environment,omitempty"`
	Name        string `json:"name,omitempty"`
	Confidence  string `json:"confidence"`
	InScope     bool   `json:"in_scope"`
	Followed    bool   `json:"followed"`
	FollowURL   string `json:"follow_url,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// New discovery stages are explicit so old API clients/checkpoints keep their
// existing network behavior. New UI and automatic project tasks opt in.
func enabled(option *bool) bool { return option != nil && *option }

// canonicalDiscoveryURL strips credentials, fragments and query secrets.
func canonicalDiscoveryURL(source, raw string) string {
	base, err := url.Parse(source)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	u := base.ResolveReference(ref)
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(u.Host, "{} \n\r\t") {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	u.RawQuery = ""
	return u.String()
}

func newDiscovery(source, raw, kind, environment, name, confidence string) *ApplicationDiscovery {
	value := canonicalDiscoveryURL(source, raw)
	if value == "" {
		return nil
	}
	u, _ := url.Parse(value)
	follow := value
	if kind == "api_base" || kind == "environment" || kind == "api_server" {
		copy := *u
		copy.Path = "/"
		copy.RawPath = ""
		follow = copy.String()
	}
	return &ApplicationDiscovery{URL: value, Host: u.Hostname(), Source: source, Kind: kind, Environment: strings.Clone(environment), Name: strings.Clone(name), Confidence: confidence, FollowURL: follow}
}

func appendDiscovery(items []*ApplicationDiscovery, item *ApplicationDiscovery) []*ApplicationDiscovery {
	if item == nil {
		return items
	}
	for _, existing := range items {
		if existing.URL == item.URL && existing.Source == item.Source && existing.Kind == item.Kind && existing.Environment == item.Environment && existing.Name == item.Name {
			return items
		}
	}
	return append(items, item)
}

func (c *crawler) discoveryInScope(raw string) bool {
	if c.cfg.AllowURL != nil && !c.cfg.AllowURL(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	for _, exclude := range c.excludes {
		if exclude.MatchString(raw) {
			return false
		}
	}
	if len(c.cfg.DiscoveryRoots) > 0 {
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		for _, root := range c.cfg.DiscoveryRoots {
			root = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(root, "*."), "."))
			if host == root || (net.ParseIP(root) == nil && strings.HasSuffix(host, "."+root)) {
				return true
			}
		}
		return false
	}
	return c.seedHosts[strings.ToLower(u.Host)] || c.allowHosts[strings.ToLower(u.Host)]
}

func (c *crawler) classifyDiscoveries(items []*ApplicationDiscovery) {
	for _, item := range items {
		item.InScope = c.discoveryInScope(item.FollowURL)
		if !item.InScope {
			item.Reason = "outside_project_scope"
		} else if !enabled(c.cfg.FollowDiscovered) && item.Kind != "api_document" {
			item.Reason = "automatic_follow_disabled"
		} else {
			item.Reason = "eligible_for_collection"
		}
	}
}

func (c *crawler) wantsDiscovery(item *ApplicationDiscovery) bool {
	if item.Kind == "api_document" || item.Kind == "api_server" {
		return enabled(c.cfg.ParseAPIDocs)
	}
	return enabled(c.cfg.DiscoverApplications)
}

func (c *crawler) followPageDiscoveries(ctx context.Context, page *Page) {
	if page == nil || page.Historical {
		return
	}
	for _, item := range page.Discoveries {
		if item.Kind == "api_document" {
			if !enabled(c.cfg.ParseAPIDocs) {
				continue
			}
		} else if !enabled(c.cfg.FollowDiscovered) {
			continue
		}
		if c.discoveryInScope(item.FollowURL) {
			c.enqueue(ctx, item.FollowURL, "discovery", 0)
		}
	}
}

// finalizeDiscoveries reconstructs results from checkpointed page-local evidence.
func finalizeDiscoveries(result *Result) {
	var discoveries []*ApplicationDiscovery
	var documents []*APIDocument
	seenDocs := map[string]bool{}
	fetched := map[string]bool{}
	for _, page := range result.Pages {
		if page == nil {
			continue
		}
		if page.Status > 0 && page.Err == "" {
			fetched[canonicalDiscoveryURL(page.URL, page.URL)] = true
		}
	}
	for _, page := range result.Pages {
		if page == nil {
			continue
		}
		for _, item := range page.Discoveries {
			discoveries = appendDiscovery(discoveries, item)
		}
		for _, document := range page.APIDocuments {
			if !seenDocs[document.URL] {
				seenDocs[document.URL] = true
				documents = append(documents, document)
			}
		}
	}
	for _, sourceMap := range result.SourceMaps {
		if sourceMap != nil {
			for _, item := range sourceMap.Discoveries {
				discoveries = appendDiscovery(discoveries, item)
			}
		}
	}
	for _, item := range discoveries {
		item.Followed = item.InScope && fetched[item.FollowURL]
	}
	sort.Slice(discoveries, func(i, j int) bool {
		left, right := discoveries[i], discoveries[j]
		return left.URL+left.Source+left.Kind+left.Environment < right.URL+right.Source+right.Kind+right.Environment
	})
	sort.Slice(documents, func(i, j int) bool { return documents[i].URL < documents[j].URL })
	result.Discoveries = discoveries
	result.APIDocuments = documents
	result.Stats.ApplicationsFound = len(discoveries)
	result.Stats.APIDocumentsFound = len(documents)
	result.Stats.APIOperationsFound = 0
	for _, document := range documents {
		result.Stats.APIOperationsFound += len(document.Operations)
	}
	result.Relations = buildDiscoveryRelations(result)
}
