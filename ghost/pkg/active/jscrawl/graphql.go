package jscrawl

import "strings"

// extractGraphQLOperations returns compact, body-free endpoint matches for
// named GraphQL operations. The operation name is kept in the route value so
// multiple queries sharing /graphql remain distinguishable in project diffs.
func extractGraphQLOperations(body string) []*Match {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]*Match, 0, 4)
	for _, groups := range graphqlOperationPattern.FindAllStringSubmatch(body, -1) {
		if len(groups) < 3 {
			continue
		}
		op := strings.ToLower(strings.TrimSpace(groups[1]))
		name := strings.TrimSpace(groups[2])
		if op == "" || name == "" {
			continue
		}
		value := "graphql:" + op + ":" + name
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, &Match{Type: "endpoint", Rule: "graphql_operation", Value: value, Severity: "info", Method: "POST"})
	}
	return out
}
