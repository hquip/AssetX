package jscrawl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type APIParameter struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required"`
}

type APIOperation struct {
	URL         string         `json:"url"`
	Path        string         `json:"path"`
	Method      string         `json:"method"`
	OperationID string         `json:"operation_id,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	Parameters  []APIParameter `json:"parameters,omitempty"`
	Security    []string       `json:"security,omitempty"`
	Deprecated  bool           `json:"deprecated,omitempty"`
}

type APIDocument struct {
	URL            string          `json:"url"`
	Version        string          `json:"version"`
	Title          string          `json:"title,omitempty"`
	Servers        []string        `json:"servers"`
	Operations     []*APIOperation `json:"operations"`
	UnresolvedRefs []string        `json:"unresolved_refs,omitempty"`
}

type apiParser struct {
	root       map[string]any
	unresolved map[string]bool
}

func object(value any) map[string]any { item, _ := value.(map[string]any); return item }
func list(value any) []any            { item, _ := value.([]any); return item }
func text(value any) string           { item, _ := value.(string); return item }

func (p *apiParser) resolve(value any) map[string]any {
	current := object(value)
	seen := map[string]bool{}
	for current != nil {
		ref := text(current["$ref"])
		if ref == "" {
			return current
		}
		if !strings.HasPrefix(ref, "#/") || seen[ref] {
			p.unresolved[ref] = true
			return nil
		}
		seen[ref] = true
		var next any = p.root
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			container := object(next)
			if container == nil {
				next = nil
				break
			}
			next = container[part]
		}
		current = object(next)
		if current == nil {
			p.unresolved[ref] = true
		}
	}
	return nil
}

func parseAPIDocument(source string, body []byte) (*APIDocument, error) {
	var root map[string]any
	trimmed := stripBOM(body)
	if !bytes.Contains(trimmed, []byte("openapi")) && !bytes.Contains(trimmed, []byte("swagger")) {
		return nil, nil
	}
	if err := json.Unmarshal(trimmed, &root); err != nil {
		if err = yaml.Unmarshal(trimmed, &root); err != nil {
			return nil, nil
		}
	}
	version := text(root["openapi"])
	swagger := text(root["swagger"])
	if !strings.HasPrefix(version, "3.") && swagger != "2.0" {
		return nil, nil
	}
	if swagger == "2.0" {
		version = swagger
	}
	paths := object(root["paths"])
	if paths == nil {
		return nil, fmt.Errorf("API document has no paths object")
	}
	parser := &apiParser{root: root, unresolved: map[string]bool{}}
	document := &APIDocument{URL: source, Version: version, Title: text(object(root["info"])["title"])}
	servers := apiServers(source, root, swagger == "2.0")
	document.Servers = servers
	serverSeen := map[string]bool{}
	for _, server := range servers {
		serverSeen[server] = true
	}
	pathNames := make([]string, 0, len(paths))
	for path := range paths {
		if strings.HasPrefix(path, "/") {
			pathNames = append(pathNames, path)
		}
	}
	sort.Strings(pathNames)
	for _, path := range pathNames {
		item := parser.resolve(paths[path])
		if item == nil {
			continue
		}
		for _, method := range []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"} {
			operation := parser.resolve(item[method])
			if operation == nil {
				continue
			}
			operationServers := servers
			if _, ok := item["servers"]; ok {
				operationServers = apiServers(source, item, false)
			}
			if _, ok := operation["servers"]; ok {
				operationServers = apiServers(source, operation, false)
			}
			parameters := parser.parameters(list(item["parameters"]), list(operation["parameters"]))
			parameters = append(parameters, parser.requestBody(operation["requestBody"])...)
			securityValue, explicit := operation["security"]
			if !explicit {
				securityValue = root["security"]
			}
			securitySet := map[string]bool{}
			for _, requirement := range list(securityValue) {
				for name := range object(requirement) {
					securitySet[name] = true
				}
			}
			for _, server := range operationServers {
				if !serverSeen[server] {
					serverSeen[server] = true
					document.Servers = append(document.Servers, server)
				}
				address := strings.TrimRight(server, "/") + path
				operationRecord := &APIOperation{URL: address, Path: path, Method: strings.ToUpper(method), OperationID: text(operation["operationId"]), Summary: text(operation["summary"]),
					Parameters: parameters, Security: sortedBooleanKeys(securitySet)}
				operationRecord.Deprecated, _ = operation["deprecated"].(bool)
				document.Operations = append(document.Operations, operationRecord)
			}
		}
	}
	document.UnresolvedRefs = sortedBooleanKeys(parser.unresolved)
	return document, nil
}

func apiServers(source string, value map[string]any, swagger bool) []string {
	base, err := url.Parse(source)
	if err != nil {
		return nil
	}
	var servers []string
	seen := map[string]bool{}
	add := func(raw string) {
		candidate := canonicalDiscoveryURL(source, raw)
		if candidate != "" && !seen[candidate] {
			seen[candidate] = true
			servers = append(servers, candidate)
		}
	}
	if swagger {
		host := text(value["host"])
		if host == "" {
			host = base.Host
		}
		path := text(value["basePath"])
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		schemes := list(value["schemes"])
		if len(schemes) == 0 {
			schemes = []any{base.Scheme}
		}
		for _, scheme := range schemes {
			add(text(scheme) + "://" + host + path)
		}
	} else {
		for _, server := range list(value["servers"]) {
			fields := object(server)
			raw := text(fields["url"])
			for variable, properties := range object(fields["variables"]) {
				if def, ok := object(properties)["default"]; ok {
					raw = strings.ReplaceAll(raw, "{"+variable+"}", fmt.Sprint(def))
				}
			}
			if strings.ContainsAny(raw, "{}") {
				continue
			}
			add(raw)
		}
		if len(servers) == 0 {
			add("/")
		}
	}
	return servers
}

func (p *apiParser) parameters(common, operation []any) []APIParameter {
	byKey := map[string]APIParameter{}
	for _, group := range [][]any{common, operation} {
		for _, value := range group {
			parameter := p.resolve(value)
			if parameter == nil {
				continue
			}
			name, location := text(parameter["name"]), text(parameter["in"])
			if name == "" || location == "" {
				continue
			}
			schema := p.resolve(parameter["schema"])
			required, _ := parameter["required"].(bool)
			if location == "body" {
				for _, field := range p.schemaFields(schema, "body", map[string]bool{}) {
					byKey[field.Location+"|"+field.Name] = field
				}
				continue
			}
			typeName := text(schema["type"])
			if typeName == "" {
				typeName = text(parameter["type"])
			}
			byKey[location+"|"+name] = APIParameter{Name: name, Location: location, Type: typeName, Required: required || location == "path"}
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []APIParameter
	for _, key := range keys {
		out = append(out, byKey[key])
	}
	return out
}

func (p *apiParser) requestBody(value any) []APIParameter {
	body := p.resolve(value)
	if body == nil {
		return nil
	}
	var out []APIParameter
	seen := map[string]bool{}
	for _, media := range object(body["content"]) {
		for _, field := range p.schemaFields(object(media)["schema"], "body", map[string]bool{}) {
			if !seen[field.Name] {
				seen[field.Name] = true
				out = append(out, field)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (p *apiParser) schemaFields(value any, location string, seen map[string]bool) []APIParameter {
	fields := object(value)
	ref := text(fields["$ref"])
	if ref != "" {
		if seen[ref] {
			return nil
		}
		seen[ref] = true
	}
	schema := p.resolve(value)
	if schema == nil {
		return nil
	}
	required := map[string]bool{}
	for _, item := range list(schema["required"]) {
		required[text(item)] = true
	}
	var out []APIParameter
	properties := object(schema["properties"])
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		field := p.resolve(properties[name])
		out = append(out, APIParameter{Name: name, Location: location, Type: text(field["type"]), Required: required[name]})
	}
	for _, key := range []string{"allOf", "oneOf", "anyOf"} {
		for _, item := range list(schema[key]) {
			out = append(out, p.schemaFields(item, location, seen)...)
		}
	}
	if text(schema["type"]) == "array" {
		out = append(out, p.schemaFields(schema["items"], location, seen)...)
	}
	return out
}

func apiDocumentDiscoveries(document *APIDocument) []*ApplicationDiscovery {
	var out []*ApplicationDiscovery
	for _, server := range document.Servers {
		out = appendDiscovery(out, newDiscovery(document.URL, server, "api_server", "", document.Title, "high"))
	}
	return out
}

// Swagger resource/config responses contain document pointers, not operations.
func apiConfigDiscoveries(source string, body []byte) []*ApplicationDiscovery {
	if !isAPIDocumentURL(source) {
		return nil
	}
	var value any
	if json.Unmarshal(stripBOM(body), &value) != nil {
		return nil
	}
	var out []*ApplicationDiscovery
	var walk func(any)
	walk = func(value any) {
		switch item := value.(type) {
		case []any:
			for _, child := range item {
				walk(child)
			}
		case map[string]any:
			for key, child := range item {
				if key == "url" || key == "location" || key == "configUrl" {
					if raw := text(child); raw != "" {
						out = appendDiscovery(out, newDiscovery(source, raw, "api_document", "", "Swagger resource", "high"))
					}
				} else if key == "urls" {
					walk(child)
				}
			}
		}
	}
	walk(value)
	return out
}

func sortedBooleanKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
