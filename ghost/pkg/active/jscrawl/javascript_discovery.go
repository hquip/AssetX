package jscrawl

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

func walkDiscoveryAST(root ast.Node, visit func(ast.Node)) {
	seen := map[uintptr]bool{}
	var node func(ast.Node)
	var child func(reflect.Value)
	child = func(value reflect.Value) {
		if !value.IsValid() {
			return
		}
		if value.Kind() == reflect.Interface {
			if !value.IsNil() {
				child(value.Elem())
			}
			return
		}
		if value.Kind() == reflect.Slice {
			for i := 0; i < value.Len(); i++ {
				child(value.Index(i))
			}
			return
		}
		if value.CanInterface() {
			if n, ok := value.Interface().(ast.Node); ok && !isNilASTNode(n) {
				node(n)
				return
			}
		}
		if value.Kind() == reflect.Struct {
			for i := 0; i < value.NumField(); i++ {
				if value.Field(i).CanInterface() {
					child(value.Field(i))
				}
			}
		}
	}
	node = func(n ast.Node) {
		if n == nil || isNilASTNode(n) {
			return
		}
		value := reflect.ValueOf(n)
		if value.Kind() == reflect.Ptr {
			if seen[value.Pointer()] {
				return
			}
			seen[value.Pointer()] = true
			value = value.Elem()
		}
		visit(n)
		if value.Kind() == reflect.Struct {
			for i := 0; i < value.NumField(); i++ {
				if value.Field(i).CanInterface() {
					child(value.Field(i))
				}
			}
		}
	}
	node(root)
}

type staticJSResolver struct {
	bindings  map[string]ast.Expression
	ambiguous map[string]bool
}

func (r staticJSResolver) value(expression ast.Expression, depth int) []string {
	if expression == nil || depth > 24 {
		return nil
	}
	if literal, ok := stringValue(expression); ok {
		return []string{literal}
	}
	switch n := expression.(type) {
	case *ast.Identifier:
		name := n.Name.String()
		if !r.ambiguous[name] {
			return r.value(r.bindings[name], depth+1)
		}
	case *ast.DotExpression:
		return r.value(r.member(n.Left, n.Identifier.Name.String(), depth+1), depth+1)
	case *ast.BracketExpression:
		if key, ok := stringValue(n.Member); ok {
			return r.value(r.member(n.Left, key, depth+1), depth+1)
		}
	case *ast.ConditionalExpression:
		return append(r.value(n.Consequent, depth+1), r.value(n.Alternate, depth+1)...)
	case *ast.BinaryExpression:
		if n.Operator.String() == "+" {
			var out []string
			for _, left := range r.value(n.Left, depth+1) {
				for _, right := range r.value(n.Right, depth+1) {
					out = append(out, left+right)
				}
			}
			return out
		}
	}
	return nil
}

func (r staticJSResolver) member(expression ast.Expression, name string, depth int) ast.Expression {
	if depth > 24 {
		return nil
	}
	if identifier, ok := expression.(*ast.Identifier); ok && !r.ambiguous[identifier.Name.String()] {
		return r.member(r.bindings[identifier.Name.String()], name, depth+1)
	}
	if object, ok := expression.(*ast.ObjectLiteral); ok {
		for _, property := range object.Value {
			if keyed, ok := property.(*ast.PropertyKeyed); ok && propertyKeyName(keyed.Key) == name {
				return keyed.Value
			}
		}
	}
	return nil
}

func environmentName(name string) string {
	switch strings.ToLower(name) {
	case "prod", "production", "online":
		return "production"
	case "dev", "development":
		return "development"
	case "test", "testing", "qa":
		return "test"
	case "stage", "staging", "pre", "preprod", "preview":
		return "staging"
	case "uat":
		return "uat"
	case "internal", "intranet":
		return "internal"
	case "gray", "grey", "canary":
		return "canary"
	}
	return ""
}

func applicationKey(name string) bool {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
	return name == "baseurl" || name == "baseuri" || name == "apibase" || name == "apiurl" || name == "apiroot" || name == "apiendpoint" || name == "apiorigin" || name == "backendurl" || name == "serverurl" || name == "apibaseurl" || name == "gatewayurl" || strings.HasSuffix(name, "apiurl") || strings.HasSuffix(name, "baseurl")
}

func isAPIDocumentURL(raw string) bool {
	value := strings.ToLower(strings.SplitN(strings.SplitN(raw, "?", 2)[0], "#", 2)[0])
	for _, suffix := range []string{"/swagger.json", "/swagger.yaml", "/swagger.yml", "/openapi.json", "/openapi.yaml", "/openapi.yml", "/api-docs", "/swagger-resources", "/swagger-config"} {
		if strings.HasSuffix(value, suffix) {
			return true
		}
	}
	return false
}

// extractJavaScriptIntelligence parses once; no JavaScript is executed.
func extractJavaScriptIntelligence(source, code string, useAST, discover bool) ([]*Match, []*ApplicationDiscovery) {
	if code == "" {
		return nil, nil
	}
	program, err := parser.ParseFile(nil, "", code, parser.IgnoreRegExpErrors)
	if err != nil || program == nil {
		return nil, nil
	}
	var matches []*Match
	if useAST {
		matches = extractEndpointsProgram(program)
	}
	if !discover {
		return matches, nil
	}
	resolver := staticJSResolver{bindings: map[string]ast.Expression{}, ambiguous: map[string]bool{}}
	walkDiscoveryAST(program, func(node ast.Node) {
		if binding, ok := node.(*ast.Binding); ok {
			if identifier, ok := binding.Target.(*ast.Identifier); ok {
				name := identifier.Name.String()
				if _, exists := resolver.bindings[name]; exists {
					resolver.ambiguous[name] = true
				} else {
					resolver.bindings[name] = binding.Initializer
				}
			}
		}
	})
	var discoveries []*ApplicationDiscovery
	add := func(raw, kind, env, name, confidence string) {
		discoveries = appendDiscovery(discoveries, newDiscovery(source, raw, kind, env, name, confidence))
	}
	walkDiscoveryAST(program, func(node ast.Node) {
		switch n := node.(type) {
		case *ast.CallExpression:
			callee := strings.ToLower(callTargetName(n.Callee))
			if callee == "swaggeruibundle" || callee == "swaggerui" {
				for _, argument := range n.ArgumentList {
					walkDiscoveryAST(argument, func(child ast.Node) {
						if property, ok := child.(*ast.PropertyKeyed); ok {
							key := strings.ToLower(propertyKeyName(property.Key))
							if key == "url" || key == "configurl" {
								for _, value := range resolver.value(property.Value, 0) {
									add(value, "api_document", "", "Swagger UI configuration", "high")
								}
							}
						}
					})
				}
			}
		case *ast.PropertyKeyed:
			key := propertyKeyName(n.Key)
			kind := ""
			env := environmentName(key)
			if applicationKey(key) {
				kind = "api_base"
			} else if env != "" {
				kind = "environment"
			}
			for _, value := range resolver.value(n.Value, 0) {
				if kind != "" && (strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "//") || (kind == "api_base" && strings.HasPrefix(value, "/"))) {
					add(value, kind, env, key, "medium")
				}
				if (strings.EqualFold(key, "url") || strings.EqualFold(key, "configUrl")) && isAPIDocumentURL(value) {
					add(value, "api_document", "", key, "high")
				}
			}
		case *ast.Binding:
			if identifier, ok := n.Target.(*ast.Identifier); ok && applicationKey(identifier.Name.String()) {
				for _, value := range resolver.value(n.Initializer, 0) {
					if strings.HasPrefix(value, "http") || strings.HasPrefix(value, "/") {
						add(value, "api_base", "", identifier.Name.String(), "medium")
					}
				}
			}
		case *ast.AssignExpression:
			if dot, ok := n.Left.(*ast.DotExpression); ok && applicationKey(dot.Identifier.Name.String()) {
				for _, value := range resolver.value(n.Right, 0) {
					add(value, "api_base", "", dot.Identifier.Name.String(), "medium")
				}
			}
		case *ast.ObjectLiteral:
			var entry, name ast.Expression
			var hasRule bool
			for _, property := range n.Value {
				if keyed, ok := property.(*ast.PropertyKeyed); ok {
					switch strings.ToLower(propertyKeyName(keyed.Key)) {
					case "entry":
						entry = keyed.Value
					case "name":
						name = keyed.Value
					case "activerule":
						hasRule = true
					}
				}
			}
			if entry != nil && (name != nil || hasRule) {
				label := ""
				if names := resolver.value(name, 0); len(names) > 0 {
					label = names[0]
				}
				for _, value := range resolver.value(entry, 0) {
					if strings.HasPrefix(value, "http") || strings.HasPrefix(value, "/") {
						add(value, "micro_frontend", "", label, "high")
					}
				}
			}
		}
	})
	return matches, discoveries
}

func (c *crawler) discoverHTMLApplications(page *Page, body string) {
	if !enabled(c.cfg.DiscoverApplications) && !enabled(c.cfg.ParseAPIDocs) {
		return
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return
	}
	doc.Find("micro-app[url],wujie-app[url]").Each(func(_ int, selection *goquery.Selection) {
		if !enabled(c.cfg.DiscoverApplications) {
			return
		}
		page.Discoveries = appendDiscovery(page.Discoveries, newDiscovery(page.URL, selection.AttrOr("url", ""), "micro_frontend", "", selection.AttrOr("name", ""), "high"))
	})
	// Non-executable bootstrap JSON is config data, not a JS file.
	doc.Find("script[type='application/json']").Each(func(index int, selection *goquery.Selection) {
		_, items := extractJavaScriptIntelligence(fmt.Sprintf("%s#config-%d", page.URL, index), "("+selection.Text()+")", false, true)
		for _, item := range items {
			if c.wantsDiscovery(item) {
				page.Discoveries = appendDiscovery(page.Discoveries, item)
			}
		}
	})
}
