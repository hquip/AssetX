package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
)

func TestSavedFinalizationPrefersExactDurablePayload(t *testing.T) {
	_, _ = setupJSIntelTestServer(t)
	project, err := core.CreateProject("saved evidence", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "saved", Status: "failed", Seeds: `[]`, Config: `{}`, ProgressCompleted: 1, ProgressTotal: 1})
	if err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(`{"pages":[{"url":"https://example.test/app.js","status":200}],"duration_ms":12345,"extra_provenance":{"retain":"exact original payload"}}`)
	if err := core.SaveProjectJSRunPayload(project.ID, run.ID, payload); err != nil {
		t.Fatal(err)
	}
	result, restored, err := loadJSFinalizationResult(run, nil)
	if err != nil || !bytes.Equal(restored, payload) || result.DurationMS != 12345 {
		t.Fatalf("saved evidence changed: err=%v", err)
	}
	// No page checkpoint exists: this must use the saved payload directly.
}

func TestTransientArchiveRetryRetainsPermanentErrorsAndSuccess(t *testing.T) {
	_, _ = setupJSIntelTestServer(t)
	project, err := core.CreateProject("archive recovery", "src", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	run, err := core.SaveProjectJSRun(core.ProjectJSRun{ProjectID: project.ID, Name: "archive", Status: "failed", Seeds: `[]`, Config: `{}`})
	if err != nil {
		t.Fatal(err)
	}
	pages := []*jscrawl.Page{
		{URL: "https://example.test/ok.js", Status: 200, Historical: true},
		{URL: "https://example.test/missing.js", Err: "archive HTTP status 404", Historical: true},
		{URL: "https://example.test/denied.js", Err: "archive HTTP status 403", Historical: true},
		{URL: "https://example.test/temporary.js", Err: "archive HTTP status 503", Historical: true},
	}
	for _, page := range pages {
		body, _ := json.Marshal(jscrawl.PageCheckpoint{Page: page})
		if err := core.SaveProjectJSPageCheckpoint(project.ID, run.ID, page.URL, body); err != nil {
			t.Fatal(err)
		}
	}
	automatic, err := loadJSIntelResumeWithNavigation(project.ID, run.ID, nil, true)
	if err != nil || len(automatic.Pages) != 3 {
		t.Fatalf("automatic recovery lost evidence: %d %v", len(automatic.Pages), err)
	}
	for _, page := range automatic.Pages {
		if strings.Contains(page.URL, "temporary") {
			t.Fatal("temporary failure was marked fetched")
		}
	}
	manual, err := loadJSIntelResume(project.ID, run.ID)
	if err != nil || len(manual.Pages) != 1 {
		t.Fatalf("manual retry must retry all failures: %v", err)
	}
}

func TestArchiveRetryPolicySurvivesRestartButManualRetryResetsIt(t *testing.T) {
	previous := core.ProjectJSRun{ProjectID: 1, Name: "retry", Seeds: `["https://example.test"]`, Config: `{"retry_transient_only":true}`}
	resume, err := retryJSIntelRequest(&http.Request{Body: http.NoBody}, previous)
	if err != nil || !resume.RetryTransientOnly {
		t.Fatal("restart discarded retry policy", err)
	}
	manual, err := retryJSIntelRequest(httptest.NewRequest(http.MethodPost, "/", nil), previous, true)
	if err != nil || manual.RetryTransientOnly {
		t.Fatal("manual retry inherited automatic skip policy", err)
	}
	auto, err := retryJSIntelRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"retry_transient_only":true}`)), previous, true)
	if err != nil || !auto.RetryTransientOnly {
		t.Fatal("explicit automatic retry policy was lost", err)
	}
}

func TestSavedHistoricalFinalizationCannotHideTemporaryErrors(t *testing.T) {
	pages := []*jscrawl.Page{{Historical: true, Status: 200}, {Historical: true, Err: "archive HTTP status 503"}}
	status, reason, summary := historicalJSOutcome(pages, "done", "")
	if status != "failed" || !summary.Retryable || !strings.Contains(reason, "temporary failures") {
		t.Fatal("incomplete archive was marked successful")
	}
	_, reason, summary = historicalJSOutcome([]*jscrawl.Page{{Historical: true, Err: "archive HTTP status 404"}}, "done", "")
	if summary.Retryable || !strings.Contains(reason, "unavailable") {
		t.Fatal("removed snapshot was scheduled for retry")
	}
	status, reason, _ = historicalJSOutcome(pages, "cancelled", "user stop")
	if status != "cancelled" || reason != "user stop" {
		t.Fatal("user cancellation was replaced")
	}
}
