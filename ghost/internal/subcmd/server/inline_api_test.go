package server

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"testing"

	"github.com/hquip/agent_ai/pkg/config"
	"github.com/hquip/agent_ai/pkg/core"
)

func TestProjectInlineScriptEndpoint(t *testing.T) {
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := core.InitDB(); err != nil {
		t.Fatal(err)
	}
	project, err := core.CreateProject("inline", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "run", Seeds: `[]`, Config: `{}`, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	structured := core.ProjectJSStructuredResult{InlineScripts: []core.ProjectJSInlineScript{
		{PageURL: "https://example.test/", ScriptIndex: 0, Type: "classic", BodyLength: 12, BodySHA256: "abc", IsKey: true, KeyScore: 40, Reasons: []string{"builtin_secret"}},
	}}
	if err := core.ReplaceProjectJSStructuredResult(project.ID, run.ID, structured); err != nil {
		t.Fatal(err)
	}
	srv := &server{dbReady: true, cfg: &config.Config{}, store: newRunStore(5)}
	mux := http.NewServeMux()
	srv.registerProjectRoutes(mux)
	response := projectAPIRequest(t, mux, http.MethodGet, "/api/projects/"+strconv.Itoa(project.ID)+"/js-runs/"+strconv.Itoa(run.ID)+"/inline-scripts?page=1&page_size=10", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("endpoint status=%d body=%s", response.Code, response.Body.String())
	}
	var page core.ProjectJSInlineScriptPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || !page.Items[0].IsKey || page.Items[0].PageURL != "https://example.test/" {
		t.Fatalf("unexpected inline page: %+v", page)
	}
}
