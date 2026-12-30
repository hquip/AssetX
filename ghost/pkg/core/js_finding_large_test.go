package core

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCompleteProjectJSPreservesLargeDistinctFindingValues(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "large finding", "running")
	prefix := strings.Repeat("响应内容\x00", 8192)
	values := []string{prefix + "first", prefix + "second"}
	result := projectJSResultFixture(1)
	result.Findings = nil
	for _, value := range values {
		result.Findings = append(result.Findings, ProjectJSFinding{
			SourceURL: "https://example.test/app.js", Engine: "builtin", Rule: "large-response", DisplayValue: value,
		})
	}
	result.Findings = append(result.Findings, ProjectJSFinding{
		SourceURL: "https://example.test/app.js", Engine: "hae", Rule: "protected",
		DisplayValue: strings.Repeat("must-remain-private\x00", 10000), Protected: true,
	})
	payload, err := json.Marshal(map[string]any{"values": values})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", payload, result); err != nil {
		t.Fatal(err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, value := range values {
		visible := strings.ReplaceAll(value, "\x00", `\u0000`)
		var count int
		if err := db.QueryRow("SELECT count(*) FROM project_js_findings WHERE run_id=? AND display_value=?", run.ID, visible).Scan(&count); err != nil || count != 1 {
			t.Fatalf("large evidence was lost or merged: count=%d err=%v", count, err)
		}
	}
	var protected string
	if err := db.QueryRow("SELECT display_value FROM project_js_findings WHERE run_id=? AND protected=1", run.ID).Scan(&protected); err != nil || protected != "[受保护的匹配值]" {
		t.Fatalf("protected finding leaked: %v", err)
	}
	stored, err := LoadProjectJSRunPayload(project.ID, run.ID)
	if err != nil || string(stored) != string(payload) {
		t.Fatal("original evidence payload was changed", err)
	}
}

func TestJSFindingValueTenMBBoundary(t *testing.T) {
	exact := strings.Repeat("x", MaxJSFindingValueBytes)
	if got := LimitJSFindingValue(exact); got != exact {
		t.Fatal("exactly 10 MiB must remain intact")
	}
	value := strings.Repeat("界", MaxJSFindingValueBytes/3+100)
	got := LimitJSFindingValue(value)
	if len(got) > MaxJSFindingValueBytes || !utf8.ValidString(got) || !strings.Contains(got, "[truncated: original_bytes=") {
		t.Fatal("oversized UTF-8 evidence was not safely bounded")
	}
	if LimitJSFindingValue(exact+"first") == LimitJSFindingValue(exact+"second") {
		t.Fatal("distinct evidence with the same 10 MiB prefix was merged")
	}
}

func TestCompleteProjectJSShortensOversizedFindingsWithoutLosingPayload(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "oversized finding", "running")
	prefix := strings.Repeat("x", MaxJSFindingValueBytes)
	values := []string{prefix + "first", prefix + "second"}
	result := projectJSResultFixture(1)
	result.Findings = nil
	for _, value := range values {
		result.Findings = append(result.Findings, ProjectJSFinding{
			SourceURL: "https://example.test/app.js", Engine: "builtin", Rule: "large-response", DisplayValue: value,
		})
	}
	payload, err := json.Marshal(map[string]any{"values": values})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompleteProjectJSRun(project.ID, run.ID, "done", "", payload, result); err != nil {
		t.Fatal(err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var count, maximum int
	if err := db.QueryRow("SELECT count(*),max(length(CAST(display_value AS BLOB))) FROM project_js_findings WHERE run_id=?", run.ID).Scan(&count, &maximum); err != nil || count != 2 || maximum > MaxJSFindingValueBytes {
		t.Fatalf("oversized finding storage: count=%d maximum=%d err=%v", count, maximum, err)
	}
	stored, err := LoadProjectJSRunPayload(project.ID, run.ID)
	if err != nil || string(stored) != string(payload) {
		t.Fatal("original evidence payload was changed", err)
	}
}
