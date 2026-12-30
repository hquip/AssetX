package jscrawl

import (
	"net/url"
	"path"
	"strings"
)

func (c *crawler) expansionReferences(page *Page) []string {
	if c.cfg.FollowDocumentLinks == nil || *c.cfg.FollowDocumentLinks {
		return page.References
	}
	if !page.BodyIsHTML && !strings.Contains(strings.ToLower(page.ContentType), "html") {
		return page.References
	}
	if page.ResourceReferences != nil {
		return page.ResourceReferences
	}
	// Legacy checkpoints do not distinguish anchors from resource references.
	// Keep their observations/findings and resume executable resources; known
	// application entries continue through followPageDiscoveries separately.
	var resources []string
	for _, ref := range page.References {
		u, err := url.Parse(ref)
		if err != nil {
			continue
		}
		switch strings.ToLower(path.Ext(u.Path)) {
		case ".js", ".mjs", ".cjs", ".css", ".map", ".json", ".wasm":
			resources = append(resources, ref)
		}
	}
	return resources
}
