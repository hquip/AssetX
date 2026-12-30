package jscrawl

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

type DiscoveryNode struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Label      string `json:"label"`
	Confidence string `json:"confidence"`
}
type DiscoveryEdge struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Relation   string `json:"relation"`
	Source     string `json:"source"`
	Confidence string `json:"confidence"`
}
type DiscoveryRelations struct {
	Nodes []DiscoveryNode `json:"nodes"`
	Edges []DiscoveryEdge `json:"edges"`
}

// buildDiscoveryRelations preserves all URLs. Shared code and route prefixes
// are association evidence, not reasons to merge assets or claim ownership.
func buildDiscoveryRelations(result *Result) *DiscoveryRelations {
	nodes := map[string]DiscoveryNode{}
	edges := map[string]DiscoveryEdge{}
	addNode := func(kind, label, confidence string) string {
		id := kind + ":" + fmt.Sprintf("%x", sha256.Sum256([]byte(label)))
		if _, ok := nodes[id]; !ok {
			nodes[id] = DiscoveryNode{ID: id, Type: kind, Label: label, Confidence: confidence}
		}
		return id
	}
	addEdge := func(from, to, relation, source, confidence string) {
		if from == to {
			return
		}
		key := from + "|" + to + "|" + relation
		edges[key] = DiscoveryEdge{From: from, To: to, Relation: relation, Source: source, Confidence: confidence}
	}
	for _, page := range result.Pages {
		if page == nil {
			continue
		}
		id := addNode("resource", page.URL, "high")
		if isJavaScriptPage(page) && page.BodySHA256 != "" && page.BodyLen > 0 {
			code := addNode("script_hash", page.BodySHA256, "medium")
			addEdge(id, code, "has_script_content", page.URL, "medium")
		}
		for _, reference := range page.References {
			child := addNode("resource", reference, "high")
			addEdge(id, child, "references_resource", page.URL, "high")
		}
	}
	for _, item := range result.Discoveries {
		parent := addNode("resource", strings.SplitN(item.Source, "#", 2)[0], "high")
		child := addNode("application", item.URL, item.Confidence)
		addEdge(parent, child, "declares_"+item.Kind, item.Source, item.Confidence)
	}
	for _, document := range result.APIDocuments {
		parent := addNode("resource", document.URL, "high")
		groups := map[string]bool{}
		for _, operation := range document.Operations {
			parts := strings.FieldsFunc(operation.Path, func(r rune) bool { return r == '/' })
			count := min(2, len(parts))
			if count > 0 && (parts[0] == "api" || strings.HasPrefix(parts[0], "v")) {
				count = min(3, len(parts))
			}
			prefix := "/" + strings.Join(parts[:count], "/")
			groups[prefix] = true
		}
		for _, prefix := range sortedBooleanKeys(groups) {
			group := addNode("api_prefix", document.URL+" :: "+prefix, "low")
			addEdge(parent, group, "documents_route_group", document.URL, "low")
		}
	}
	graph := &DiscoveryRelations{}
	for _, node := range nodes {
		graph.Nodes = append(graph.Nodes, node)
	}
	for _, edge := range edges {
		graph.Edges = append(graph.Edges, edge)
	}
	sort.Slice(graph.Nodes, func(i, j int) bool { return graph.Nodes[i].ID < graph.Nodes[j].ID })
	sort.Slice(graph.Edges, func(i, j int) bool {
		return graph.Edges[i].From+graph.Edges[i].To+graph.Edges[i].Relation < graph.Edges[j].From+graph.Edges[j].To+graph.Edges[j].Relation
	})
	return graph
}
