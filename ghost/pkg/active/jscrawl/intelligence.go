package jscrawl

import (
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

const keyJavaScriptScoreThreshold = 30

var (
	colonRouteParameter = regexp.MustCompile(`(?:^|/):([A-Za-z_][A-Za-z0-9_-]*)`)
	braceRouteParameter = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_-]*)\}`)
)

// finalizeIntelligence is deliberately a pure post-processing step. Both the
// internal crawler and external katana path call it after all network work has
// completed, so structured intelligence cannot cause additional requests.
func finalizeIntelligence(result *Result) {
	if result == nil {
		return
	}
	result.JavaScript = deriveJavaScript(result.Pages, result.SourceMaps)
	result.Routes = deriveRoutes(result)
	result.Stats.RoutesFound = len(result.Routes)
	finalizeDiscoveries(result)
}

func FinalizeResult(result *Result) {
	result.Endpoints, result.Secrets, result.Stats = aggregate(result.Pages, nil)
	finalizeIntelligence(result)
}

func hasJavaScriptPath(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		raw = stripQuery(raw)
	} else {
		raw = parsed.Path
	}
	lower := strings.ToLower(raw)
	return strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs")
}

func isJavaScriptPage(page *Page) bool {
	if page == nil || JavaScriptResponseIssue(page) != "" {
		return false
	}
	contentType := strings.ToLower(page.ContentType)
	return strings.EqualFold(page.Source, "js") ||
		strings.Contains(contentType, "javascript") ||
		strings.Contains(contentType, "ecmascript") ||
		hasJavaScriptPath(page.URL)
}

func appendUniqueMatch(matches []*Match, candidate *Match) []*Match {
	if candidate == nil {
		return matches
	}
	for _, match := range matches {
		if match != nil && match.Type == candidate.Type && match.Rule == candidate.Rule &&
			match.Value == candidate.Value && match.Method == candidate.Method {
			return matches
		}
	}
	return append(matches, candidate)
}

func deriveJavaScript(pages []*Page, sourceMaps []*SourceMapInfo) []*JavaScriptFile {
	mapByScript := make(map[string]string, len(sourceMaps))
	for _, sourceMap := range sourceMaps {
		if sourceMap == nil || strings.TrimSpace(sourceMap.URL) == "" {
			continue
		}
		key := sourceMapScriptKey(sourceMap.URL)
		if key != "" && (mapByScript[key] == "" || sourceMap.URL < mapByScript[key]) {
			mapByScript[key] = sourceMap.URL
		}
	}

	referenceCount := make(map[string]int)
	for _, page := range pages {
		if page == nil {
			continue
		}
		seen := map[string]struct{}{}
		for _, reference := range page.References {
			key := canonicalReferenceKey(reference)
			if key == "" {
				continue
			}
			seen[key] = struct{}{}
		}
		for key := range seen {
			referenceCount[key]++
		}
	}

	out := make([]*JavaScriptFile, 0)
	for _, page := range pages {
		if !isJavaScriptPage(page) {
			continue
		}
		endpointSet := map[string]struct{}{}
		secretCount := 0
		for _, match := range page.Matches {
			if match == nil {
				continue
			}
			if match.Type == "endpoint" {
				endpointSet[match.Value] = struct{}{}
			} else if match.Type == "secret" {
				secretCount++
			}
		}
		file := &JavaScriptFile{
			URL: page.URL, Source: page.Source, Depth: page.Depth, Status: page.Status,
			ContentType: page.ContentType, BodyLen: page.BodyLen, BodySHA256: page.BodySHA256,
			Historical: page.Historical, SnapshotURL: page.SnapshotURL,
			ArchivedAt: page.ArchivedAt, ArchiveDigest: page.ArchiveDigest,
			SourceMapURL:  mapByScript[sourceMapPageKey(page.URL)],
			EndpointCount: len(endpointSet), BuiltinMatches: len(page.Matches),
			HaEMatches:     len(page.HaEMatches),
			ReferenceCount: referenceCount[canonicalReferenceKey(page.URL)],
		}
		file.KeyScore, file.Reasons = scoreJavaScript(file, secretCount)
		file.IsKey = file.KeyScore >= keyJavaScriptScoreThreshold
		out = append(out, file)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL != out[j].URL {
			return out[i].URL < out[j].URL
		}
		if out[i].ArchivedAt != out[j].ArchivedAt {
			return out[i].ArchivedAt < out[j].ArchivedAt
		}
		return out[i].ArchiveDigest < out[j].ArchiveDigest
	})
	return out
}

func scoreJavaScript(file *JavaScriptFile, secretCount int) (score int, reasons []string) {
	reasons = make([]string, 0, 6)
	if secretCount > 0 {
		score += 40 + minIntelligence((secretCount-1)*5, 10)
		reasons = append(reasons, "builtin_secret")
	}
	if file.EndpointCount > 0 {
		score += minIntelligence(file.EndpointCount*6, 24)
		reasons = append(reasons, "builtin_endpoints")
	}
	if file.HaEMatches > 0 {
		score += minIntelligence(file.HaEMatches*10, 25)
		reasons = append(reasons, "hae_matches")
	}
	if file.SourceMapURL != "" {
		score += 20
		reasons = append(reasons, "source_map")
	}
	filenameScore, filenameReason := importantJavaScriptFilename(file.URL)
	if filenameScore > 0 {
		score += filenameScore
		reasons = append(reasons, filenameReason)
	}
	if file.ReferenceCount > 0 {
		score += minIntelligence(file.ReferenceCount*4, 20)
		reasons = append(reasons, "references")
	}
	return score, reasons
}

func importantJavaScriptFilename(raw string) (int, string) {
	parsed, _ := url.Parse(raw)
	name := strings.ToLower(path.Base(parsed.Path))
	tokens := strings.FieldsFunc(name, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	for _, token := range tokens {
		if token == "config" || token == "env" {
			return 45, "filename_config_env"
		}
	}
	for _, token := range tokens {
		switch token {
		case "main", "app", "index", "runtime":
			return 30, "filename_entrypoint"
		}
	}
	return 0, ""
}

func sourceMapPageKey(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func sourceMapScriptKey(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	if strings.HasSuffix(strings.ToLower(parsed.Path), ".map") {
		parsed.Path = parsed.Path[:len(parsed.Path)-len(".map")]
	}
	return parsed.String()
}

func canonicalReferenceKey(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	parsed.Fragment = ""
	return parsed.String()
}

type routeAccumulator struct {
	route      *Route
	methods    map[string]struct{}
	sources    map[string]struct{}
	rules      map[string]struct{}
	parameters map[string]struct{}
}

func deriveRoutes(result *Result) []*Route {
	byValue := map[string]*routeAccumulator{}
	add := func(value, kind, method, source, rule string, parameters []string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		acc := byValue[value]
		if acc == nil {
			acc = &routeAccumulator{route: &Route{Value: value, Kind: kind}, methods: map[string]struct{}{},
				sources: map[string]struct{}{}, rules: map[string]struct{}{}, parameters: map[string]struct{}{}}
			byValue[value] = acc
		} else if routeKindPriority(kind) > routeKindPriority(acc.route.Kind) {
			acc.route.Kind = kind
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method != "" {
			acc.methods[method] = struct{}{}
		}
		if source = strings.TrimSpace(source); source != "" {
			acc.sources[source] = struct{}{}
		}
		if rule = strings.TrimSpace(rule); rule != "" {
			acc.rules[rule] = struct{}{}
		}
		for _, parameter := range append(routeParameters(value), parameters...) {
			if parameter = strings.TrimSpace(parameter); parameter != "" {
				acc.parameters[parameter] = struct{}{}
			}
		}
	}

	for _, page := range result.Pages {
		if page == nil {
			continue
		}
		for _, match := range page.Matches {
			if match == nil || match.Type != "endpoint" {
				continue
			}
			add(match.Value, classifyRoute(match.Value, match.Rule), match.Method, page.URL, match.Rule, nil)
		}
	}
	for _, form := range result.Forms {
		if form == nil {
			continue
		}
		parameters := make([]string, 0, len(form.Inputs))
		for _, input := range form.Inputs {
			if input != nil {
				parameters = append(parameters, input.Name)
			}
		}
		add(form.Action, "form", form.Method, form.URL, "html_form", parameters)
	}
	for _, page := range result.Pages {
		if page != nil {
			for _, endpoint := range page.RuntimeEndpoints {
				add(endpoint.URL, "api", endpoint.Method, endpoint.Source, "browser_runtime_request", endpoint.Parameters)
			}
		}
	}
	for _, page := range result.Pages {
		if page != nil {
			for _, document := range page.APIDocuments {
				for _, operation := range document.Operations {
					var parameters []string
					for _, parameter := range operation.Parameters {
						parameters = append(parameters, parameter.Name)
					}
					add(operation.URL, "api", operation.Method, document.URL, "openapi_operation", parameters)
				}
			}
		}
	}
	for _, websocket := range result.WebSockets {
		add(websocket, "websocket", "", "", "websocket_url", nil)
	}

	visited := map[string]bool{}
	for _, page := range result.Pages {
		if page != nil {
			visited[strings.TrimSpace(page.URL)] = true
		}
	}
	for _, endpoint := range result.Endpoints {
		endpoint = strings.TrimSpace(endpoint)
		if !fallbackRouteCandidate(endpoint, visited[endpoint]) {
			continue
		}
		add(endpoint, classifyRoute(endpoint, "result_endpoint"), "", "", "result_endpoint", nil)
	}

	out := make([]*Route, 0, len(byValue))
	for _, acc := range byValue {
		acc.route.Methods = sortedSet(acc.methods)
		acc.route.Sources = sortedSet(acc.sources)
		acc.route.Rules = sortedSet(acc.rules)
		acc.route.Parameters = sortedSet(acc.parameters)
		out = append(out, acc.route)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

func classifyRoute(value, rule string) string {
	if rule == "openapi_operation" {
		return "api"
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return "websocket"
	}
	if isAPIRoute(value) {
		return "api"
	}
	if rule == "graphql_operation" || strings.HasPrefix(lower, "graphql:") {
		return "api"
	}
	if rule == "route_object" || rule == "route_call" || rule == "ast_route_object" {
		return "spa"
	}
	return "url"
}

func isAPIRoute(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	lower := strings.ToLower(parsed.Path)
	segments := strings.Split(strings.Trim(lower, "/"), "/")
	if len(segments) == 0 {
		return false
	}
	first := segments[0]
	if first == "api" || first == "graphql" || first == "rest" || first == "internal" ||
		first == "auth" || first == "oauth" || first == "sso" || first == "backend" || first == "gateway" {
		return true
	}
	return len(first) >= 2 && first[0] == 'v' && first[1] >= '0' && first[1] <= '9'
}

func fallbackRouteCandidate(value string, visited bool) bool {
	if value == "" {
		return false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") || strings.HasPrefix(lower, "graphql:") || isAPIRoute(value) {
		return true
	}
	if visited {
		return false
	}
	if strings.Contains(value, ":") || strings.Contains(value, "{") {
		return true
	}
	// Relative endpoint fallbacks come from body/source-map extraction. In
	// contrast, external katana's ordinary visited pages are absolute URLs.
	return strings.HasPrefix(value, "/")
}

func routeParameters(raw string) []string {
	set := map[string]struct{}{}
	if parsed, err := url.Parse(strings.TrimSpace(raw)); err == nil {
		for name := range parsed.Query() {
			if name = strings.TrimSpace(name); name != "" {
				set[name] = struct{}{}
			}
		}
	}
	for _, match := range colonRouteParameter.FindAllStringSubmatch(raw, -1) {
		if len(match) > 1 {
			set[match[1]] = struct{}{}
		}
	}
	for _, match := range braceRouteParameter.FindAllStringSubmatch(raw, -1) {
		if len(match) > 1 {
			set[match[1]] = struct{}{}
		}
	}
	return sortedSet(set)
}

func routeKindPriority(kind string) int {
	switch kind {
	case "websocket":
		return 5
	case "form":
		return 4
	case "api":
		return 3
	case "spa":
		return 2
	default:
		return 1
	}
}

func sortedSet(set map[string]struct{}) []string {
	if len(set) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func minIntelligence(a, b int) int {
	if a < b {
		return a
	}
	return b
}
