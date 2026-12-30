package jscrawl

import "testing"

func TestRelationsKeepDistinctURLsAndEvidenceConfidence(t *testing.T) {
	result := &Result{Pages: []*Page{
		{URL: "https://one.example.test/app.js", ContentType: "application/javascript", BodyLen: 100, BodySHA256: "same-code"},
		{URL: "https://two.example.test/app.js", ContentType: "application/javascript", BodyLen: 100, BodySHA256: "same-code"},
	}, Discoveries: []*ApplicationDiscovery{{URL: "https://test.example.test/", Source: "https://one.example.test/app.js", Kind: "environment", Confidence: "medium"}},
		APIDocuments: []*APIDocument{{URL: "https://one.example.test/openapi.json", Operations: []*APIOperation{{Path: "/api/users/{id}"}, {Path: "/api/orders/export"}}}}}
	graph := buildDiscoveryRelations(result)
	var hashes, resources, groups int
	for _, node := range graph.Nodes {
		switch node.Type {
		case "script_hash":
			hashes++
		case "resource":
			resources++
		case "api_prefix":
			groups++
			if node.Confidence != "low" {
				t.Fatal("prefix grouping falsely claims service identity")
			}
		}
	}
	if hashes != 1 || resources != 3 || groups != 2 || len(result.Pages) != 2 {
		t.Fatalf("relation model lost assets: %+v", graph)
	}
	var references int
	for _, edge := range graph.Edges {
		if edge.Relation == "has_script_content" {
			references++
		}
	}
	if references != 2 {
		t.Fatal("same code did not preserve both URL edges")
	}
}
