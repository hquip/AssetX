package server

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/hquip/agent_ai/pkg/core"
)

const webScopeMarker = "foreign-scope-v1:"

type webScopeItem struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type projectWebScope struct {
	Include []webScopeItem `json:"include"`
	Exclude []webScopeItem `json:"exclude"`
}

func readProjectWebScope(scopes []core.ProjectScope) *projectWebScope {
	var combined *projectWebScope
	for _, scope := range scopes {
		if strings.HasPrefix(scope.Note, webScopeMarker) {
			var spec projectWebScope
			// Invalid policy fails closed instead of silently widening to a host.
			if json.Unmarshal([]byte(strings.TrimPrefix(scope.Note, webScopeMarker)), &spec) != nil {
				return &projectWebScope{}
			}
			if combined == nil {
				combined = &projectWebScope{}
			}
			combined.Include = append(combined.Include, spec.Include...)
			combined.Exclude = append(combined.Exclude, spec.Exclude...)
		}
	}
	return combined
}

func webScopeMatch(item webScopeItem, parsed *url.URL) bool {
	host := strings.ToLower(parsed.Hostname())
	value := strings.ToLower(strings.TrimSuffix(item.Value, "."))
	switch item.Kind {
	case "host":
		return host == value
	case "wildcard":
		return strings.HasSuffix(host, "."+value)
	case "url":
		base, err := url.Parse(item.Value)
		if err != nil || !strings.EqualFold(base.Host, parsed.Host) || !strings.EqualFold(base.Scheme, parsed.Scheme) {
			return false
		}
		path := strings.TrimSuffix(base.EscapedPath(), "*")
		return parsed.EscapedPath() == path || strings.HasPrefix(parsed.EscapedPath(), strings.TrimSuffix(path, "/")+"/")
	}
	return false
}

func (spec *projectWebScope) allowed(raw string) bool {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw + "/"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	for _, item := range spec.Exclude {
		if webScopeMatch(item, parsed) {
			return false
		}
	}
	for _, item := range spec.Include {
		if webScopeMatch(item, parsed) {
			return true
		}
	}
	return false
}
