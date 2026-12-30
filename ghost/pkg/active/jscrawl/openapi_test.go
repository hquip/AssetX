package jscrawl

import (
	"strings"
	"testing"
)

func TestOpenAPIYAMLVariablesOverridesLocalReferencesAndParameters(t *testing.T) {
	body := []byte(`openapi: 3.1.0
info: {title: Fixture}
servers:
  - url: https://{environment}.example.test/v1
    variables: {environment: {default: test}}
paths:
  /users/{id}:
    parameters: [{$ref: '#/components/parameters/UserId'}]
    get:
      operationId: getUser
      parameters: [{name: filter, in: query, schema: {type: string}}]
    post:
      servers: [{url: /special}]
      security: []
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/User'}
components:
  parameters:
    UserId: {name: id, in: path, required: true, schema: {type: string}}
  schemas:
    User:
      type: object
      required: [name]
      properties: {name: {type: string}, age: {type: integer}}
security: [{BearerAuth: []}]
`)
	document, err := parseAPIDocument("https://portal.example.test/openapi.yaml", body)
	if err != nil || document == nil || len(document.Operations) != 2 {
		t.Fatalf("parse: %+v %v", document, err)
	}
	get, post := document.Operations[0], document.Operations[1]
	if get.URL != "https://test.example.test/v1/users/{id}" || get.Method != "GET" || len(get.Parameters) != 2 || len(get.Security) != 1 {
		t.Fatalf("GET metadata: %+v", get)
	}
	if post.URL != "https://portal.example.test/special/users/{id}" || len(post.Security) != 0 || len(post.Parameters) != 3 {
		t.Fatalf("POST override: %+v", post)
	}
	var required bool
	for _, parameter := range post.Parameters {
		if parameter.Name == "name" && parameter.Location == "body" {
			required = parameter.Required
		}
	}
	if !required {
		t.Fatal("required request field lost")
	}
}

func TestSwagger2AndUnresolvedReferencesDoNotRequestAnything(t *testing.T) {
	document, err := parseAPIDocument("https://portal.example.test/swagger.json", []byte(`{"swagger":"2.0","host":"api.example.test","basePath":"/v2","schemes":["https"],"paths":{"/login":{"post":{"parameters":[{"name":"username","in":"formData","type":"string","required":true},{"$ref":"https://outside.invalid/params.json"}]}}}}`))
	if err != nil || document == nil || len(document.Operations) != 1 || document.Operations[0].URL != "https://api.example.test/v2/login" {
		t.Fatalf("Swagger2: %+v %v", document, err)
	}
	if len(document.UnresolvedRefs) != 1 || document.Operations[0].Parameters[0].Location != "formData" {
		t.Fatalf("reference/parameter lost: %+v", document)
	}
	for _, body := range []string{`<html>swagger login</html>`, `{"error":"openapi authentication required"}`, `{"openapi":"3.1.0","paths":null}`} {
		document, _ := parseAPIDocument("https://fixture.test/openapi.json", []byte(body))
		if document != nil {
			t.Fatalf("non-document accepted: %s", body)
		}
	}
	cyclic := `{"openapi":"3.0.0","paths":{"/test":{"get":{"parameters":[{"$ref":"#/components/parameters/A"}]}}},"components":{"parameters":{"A":{"$ref":"#/components/parameters/A"}}}}`
	document, err = parseAPIDocument("https://fixture.test/openapi.json", []byte(cyclic))
	if err != nil || len(document.UnresolvedRefs) != 1 || !strings.Contains(document.UnresolvedRefs[0], "parameters/A") {
		t.Fatalf("cycle not handled: %+v %v", document, err)
	}
}
