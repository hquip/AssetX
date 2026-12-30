package core

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestLargeJSCompletionStagesBeforeAtomicPublication(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "large staged result", "running")
	other := createJSRun(t, project.ID, "independent result", "running")
	if err := ReplaceProjectJSStructuredResult(project.ID, other.ID, projectJSResultFixture(1)); err != nil {
		t.Fatal(err)
	}
	result := ProjectJSStructuredResult{}
	for i := 0; i < 10001; i++ {
		result.Pages = append(result.Pages, ProjectJSPage{URL: fmt.Sprintf("https://example.test/%d", i), HTTPStatus: 200})
	}
	result.Files = []ProjectJSFile{{URL: ""}}
	if _, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", json.RawMessage(`{"saved":true}`), result); err == nil {
		t.Fatal("invalid staged result accepted")
	}
	stored, err := GetProjectJSRun(project.ID, run.ID)
	if err != nil || stored.Status != "running" || stored.Result != "" {
		t.Fatalf("invalid staging mutated original: %+v %v", stored, err)
	}
	result.Files = nil
	completed, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", json.RawMessage(`{"saved":true}`), result)
	if err != nil || completed.Status != "done" {
		t.Fatalf("large completion failed: %+v %v", completed, err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count int
	if err = db.QueryRow(`SELECT count(*) FROM project_js_pages WHERE run_id=?`, run.ID).Scan(&count); err != nil || count != 10001 {
		t.Fatalf("published rows=%d err=%v", count, err)
	}
	if err = db.QueryRow(`SELECT count(*) FROM project_js_files WHERE run_id=?`, other.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("other run changed: %d %v", count, err)
	}
}
