package server

import (
	"net/http"
	"os"
	"strconv"
	"testing"

	"github.com/hquip/agent_ai/pkg/core"
)

func TestProjectRegionEndpoints(t *testing.T) {
	dir := t.TempDir()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	s := &server{dbReady: true}
	mux := http.NewServeMux()
	s.registerProjectRoutes(mux)
	create := projectAPIRequest(t, mux, http.MethodPost, "/api/projects", map[string]any{
		"name": "Foreign Program", "region": "foreign",
	})
	if create.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", create.Code, create.Body.String())
	}
	var project core.Project
	decodeProjectAPIResponse(t, create, &project)
	if project.Region != "foreign" {
		t.Fatalf("region missing: %+v", project)
	}
	path := "/api/projects/" + strconv.Itoa(project.ID)
	for _, filter := range []string{"foreign", "domestic"} {
		response := projectAPIRequest(t, mux, http.MethodGet, "/api/projects?region="+filter, nil)
		var page core.ProjectPage
		decodeProjectAPIResponse(t, response, &page)
		want := 0
		if filter == "foreign" {
			want = 1
		}
		if response.Code != http.StatusOK || page.Total != want || len(page.Items) != want {
			t.Fatalf("filter %s: %+v status=%d", filter, page, response.Code)
		}
	}
	patch := projectAPIRequest(t, mux, http.MethodPatch, path, map[string]any{"description": "keep region"})
	decodeProjectAPIResponse(t, patch, &project)
	if patch.Code != http.StatusOK || project.Region != "foreign" {
		t.Fatalf("patch without region: %+v status=%d", project, patch.Code)
	}
	patch = projectAPIRequest(t, mux, http.MethodPatch, path, map[string]any{"region": "domestic"})
	decodeProjectAPIResponse(t, patch, &project)
	if patch.Code != http.StatusOK || project.Region != "domestic" || project.Description != "keep region" {
		t.Fatalf("region-only patch: %+v status=%d", project, patch.Code)
	}
	for _, test := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/projects?region=other", nil},
		{http.MethodPost, "/api/projects", map[string]any{"name": "Bad", "region": "other"}},
		{http.MethodPatch, path, map[string]any{"region": "other"}},
	} {
		response := projectAPIRequest(t, mux, test.method, test.path, test.body)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid group accepted: %s %s status=%d", test.method, test.path, response.Code)
		}
	}
}
