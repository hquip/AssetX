package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/core"
)

func TestLargeJSDetailsAreBoundedAndFullExportPreservesResult(t *testing.T) {
	srv, mux := setupJSIntelTestServer(t)
	_ = srv
	project, err := core.CreateProject("Large details", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "large", Seeds: `[]`, Config: `{}`, Status: "done"})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"blob":"` + strings.Repeat("r", 64<<20+1) + `"}`)
	if err = core.SaveProjectJSRunPayload(project.ID, run.ID, payload); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/projects/%d/js-runs/%d", project.ID, run.ID)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	if response.Code != 200 || response.Body.Len() > 16384 {
		t.Fatalf("large details loaded the full result: status=%d size=%d", response.Code, response.Body.Len())
	}
	var view struct {
		Result struct {
			Large bool   `json:"large_result"`
			Size  int    `json:"original_size"`
			URL   string `json:"download_url"`
		}
	}
	if err = json.Unmarshal(response.Body.Bytes(), &view); err != nil || !view.Result.Large || view.Result.Size != len(payload) {
		t.Fatalf("large preview metadata wrong: %+v %v", view, err)
	}
	exported := httptest.NewRecorder()
	mux.ServeHTTP(exported, httptest.NewRequest(http.MethodGet, view.Result.URL, nil))
	if exported.Code != 200 || exported.Header().Get("Content-Type") != "application/gzip" || exported.Header().Get("Content-Encoding") != "" {
		t.Fatal("compressed download headers wrong")
	}
	reader, err := gzip.NewReader(bytes.NewReader(exported.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, reader)
	expected := sha256.Sum256(payload)
	if err != nil || n != int64(len(payload)) || !bytes.Equal(hash.Sum(nil), expected[:]) {
		t.Fatalf("export changed full result: n=%d err=%v", n, err)
	}
}
