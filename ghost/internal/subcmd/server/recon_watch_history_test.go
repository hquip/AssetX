package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
)

func newReconWatchHistoryFixture(t *testing.T, count int) (core.Project, []int) {
	t.Helper()
	setupAssetXOutboxTestDB(t)
	project, err := core.CreateProject("history traversal", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	other, err := core.CreateProject("other history", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", core.DBPath+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	insert := func(projectID any, name string, assets []*models.Asset) int {
		// Tie all timestamps so ID ordering must also work across pages.
		result, err := tx.Exec(`INSERT INTO sessions(project_id,name,query,targets,asset_count,meta,created_at)
			VALUES(?,?,'','',?,'{}','2026-01-01T00:00:00Z')`, projectID, name, len(assets))
		if err != nil {
			t.Fatal(err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		for _, asset := range assets {
			data, err := json.Marshal(asset)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`INSERT INTO assets(session_id,data,is_raw,created_at) VALUES(?,?,0,'2026-01-01T00:00:00Z')`, id, string(data)); err != nil {
				t.Fatal(err)
			}
		}
		return int(id)
	}
	var ids []int
	for index := 0; index < count; index++ {
		assets := []*models.Asset{
			{Host: "one.example.test", URL: "https://one.example.test/", IP: fmt.Sprintf("192.0.2.%d", index%250+1)},
			{Host: "two.example.test", URL: "https://two.example.test/", IP: fmt.Sprintf("198.51.100.%d", index%250+1)},
		}
		if index == 0 {
			assets = append(assets,
				&models.Asset{URL: "https://legacy.example.test:8443/archive/only?from=history#old"},
				&models.Asset{Host: "fallback.example.test"},
				&models.Asset{URL: "https://blocked.example.test/old"},
				&models.Asset{URL: "https://private.example.test/private/data"},
				&models.Asset{URL: "https://outside.test/"},
				&models.Asset{URL: "https://example.test.attacker.test/"},
				&models.Asset{URL: "https://one.example.test/%zz"},
				&models.Asset{URL: "https://one.example.test/another?"},
			)
		}
		ids = append(ids, insert(project.ID, fmt.Sprintf("snapshot-%d", index), assets))
		if index%17 == 0 {
			insert(other.ID, "foreign snapshot", []*models.Asset{{URL: "https://foreign.example.test/"}})
			insert(nil, "unscoped snapshot", []*models.Asset{{URL: "https://loose.example.test/"}})
		}
	}
	if len(ids) > 0 {
		if _, err := tx.Exec(`INSERT INTO assets(session_id,data,is_raw,created_at)
			VALUES(?,'{"url":"https://raw.example.test/"}',1,'2026-01-01T00:00:00Z')`, ids[0]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return project, ids
}

func TestReconWatchHistoryIncludesOldUniqueOriginsAcrossPages(t *testing.T) {
	project, _ := newReconWatchHistoryFixture(t, 2*reconWatchHistoryPageSize+5)
	policy := projectAutoJSPolicy{roots: []string{"example.test"}, excludes: []string{"blocked.example.test", "/private"}}
	settings := reconWatchSettings{Sources: []string{"fixture"}, AutoJS: true, DNSBrute: true, FingerprintPivot: true, ReconLoop: true, DynamicJS: true}
	request, err := buildReconWatchRequest(context.Background(), project.ID, policy, settings)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.test", "https://one.example.test/", "https://two.example.test/", "https://legacy.example.test:8443/", "http://fallback.example.test/"}
	if !reflect.DeepEqual(request.Targets, want) {
		t.Fatalf("revisit targets=%v, want %v", request.Targets, want)
	}
	if request.ProjectID != project.ID || !request.Probe || !request.AutoJS || !request.DNSBrute || !request.FingerprintPivot || !request.ReconLoop || !request.DynamicJS || !reflect.DeepEqual(request.Sources, settings.Sources) {
		t.Fatalf("revisit settings lost: %+v", request)
	}
	if !reflect.DeepEqual(policy.roots, []string{"example.test"}) {
		t.Fatalf("policy roots modified: %v", policy.roots)
	}
	assertReconWatchHistoryDidNotStartTasks(t, project.ID)
}

func TestAssetTimelineHistoryIncludesEveryAdjacentPairAcrossPages(t *testing.T) {
	project, ids := newReconWatchHistoryFixture(t, 2*reconWatchHistoryPageSize+5)
	srv := &server{dbReady: true}
	response := httptest.NewRecorder()
	srv.handleAssetTimeline(response, httptest.NewRequest(http.MethodGet, "/timeline", nil), project.ID)
	if response.Code != http.StatusOK {
		t.Fatalf("timeline status=%d: %s", response.Code, response.Body.String())
	}
	var result struct {
		ProjectID int            `json:"project_id"`
		Snapshots []core.Session `json:"snapshots"`
		Changes   []struct {
			Kind       string    `json:"kind"`
			Key        string    `json:"key"`
			SessionID  int       `json:"session_id"`
			PreviousID int       `json:"previous_session_id"`
			ObservedAt time.Time `json:"observed_at"`
		} `json:"changes"`
		MissingIsNotRemoval bool `json:"missing_is_not_confirmed_removal"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.ProjectID != project.ID || !result.MissingIsNotRemoval || len(result.Snapshots) != len(ids) {
		t.Fatalf("timeline project=%d snapshots=%d want=%d missing_is_not_removal=%v", result.ProjectID, len(result.Snapshots), len(ids), result.MissingIsNotRemoval)
	}
	pairs := map[[2]int][]string{}
	for _, change := range result.Changes {
		pairs[[2]int{change.SessionID, change.PreviousID}] = append(pairs[[2]int{change.SessionID, change.PreviousID}], change.Kind+":"+change.Key)
		if !change.ObservedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("change observation time=%v", change.ObservedAt)
		}
		if strings.Contains(change.Key, "foreign.example.test") || strings.Contains(change.Key, "loose.example.test") || strings.Contains(change.Key, "raw.example.test") {
			t.Fatalf("unrelated observation in timeline: %+v", change)
		}
	}
	if len(pairs) != len(ids)-1 {
		t.Fatalf("adjacent pairs=%d, want %d", len(pairs), len(ids)-1)
	}
	for index, snapshot := range result.Snapshots {
		wantID := ids[len(ids)-index-1]
		if snapshot.ID != wantID || snapshot.ProjectID == nil || *snapshot.ProjectID != project.ID {
			t.Fatalf("snapshot %d=%+v, want project %d session %d", index, snapshot, project.ID, wantID)
		}
		if index+1 == len(result.Snapshots) {
			continue
		}
		pair := [2]int{snapshot.ID, ids[len(ids)-index-2]}
		changes := pairs[pair]
		if len(changes) < 2 || changes[0] != "address_changed:url:https://one.example.test/" || changes[1] != "address_changed:url:https://two.example.test/" {
			t.Fatalf("adjacent pair at index %d (including page boundaries) %v: %v", index, pair, changes)
		}
	}
	// All snapshots and changes must have deterministic order, including changes
	// to multiple keys within the same pair.
	again := httptest.NewRecorder()
	srv.handleAssetTimeline(again, httptest.NewRequest(http.MethodGet, "/timeline", nil), project.ID)
	if again.Code != http.StatusOK || again.Body.String() != response.Body.String() {
		t.Fatal("timeline order changed between identical reads")
	}
	assertReconWatchHistoryDidNotStartTasks(t, project.ID)
}

func TestReconWatchHistoryErrorsDoNotReturnPartialHistoryOrStartRun(t *testing.T) {
	project, ids := newReconWatchHistoryFixture(t, reconWatchHistoryPageSize+5)
	if _, err := core.AddProjectScope(project.ID, core.ProjectScope{ScopeType: "root_domain", Value: "example.test"}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", core.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE assets SET data='broken-json' WHERE session_id=? AND is_raw=0`, ids[0]); err != nil {
		t.Fatal(err)
	}
	policy := projectAutoJSPolicy{roots: []string{"example.test"}}
	request, err := buildReconWatchRequest(context.Background(), project.ID, policy, reconWatchSettings{})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("session %d", ids[0])) || !strings.Contains(err.Error(), "decode observation") || len(request.Targets) != 0 {
		t.Fatalf("revisit returned partial history: request=%+v err=%v", request, err)
	}
	srv := &server{dbReady: true}
	response := httptest.NewRecorder()
	srv.handleAssetTimeline(response, httptest.NewRequest(http.MethodGet, "/timeline", nil), project.ID)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), fmt.Sprintf("session %d", ids[0])) || strings.Contains(response.Body.String(), `"snapshots"`) {
		t.Fatalf("timeline silently skipped corrupt snapshot: %d %s", response.Code, response.Body.String())
	}
	// Enable only a temporary fixture plan; the unreadable old snapshot must
	// prevent dispatch from reaching handleRun at all.
	plan, err := core.SaveReconWatch(core.ReconWatch{ProjectID: project.ID, Enabled: true, IntervalMinutes: 60, Settings: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	srv.dispatchDueReconWatches(time.Unix(plan.NextRunAt+1, 0))
	plan, err = core.GetReconWatch(project.ID)
	if err != nil || plan.LastRunID != "" || !strings.Contains(plan.LastError, "scheduled revisit history") || !strings.Contains(plan.LastError, fmt.Sprintf("session %d", ids[0])) {
		t.Fatalf("dispatch history error not recorded: plan=%+v err=%v", plan, err)
	}
	checkpoints, err := core.ListRunningTaskCheckpoints()
	if err != nil || len(checkpoints) != 0 {
		t.Fatalf("history error started a task: checkpoints=%v err=%v", checkpoints, err)
	}
	page, err := core.ListProjectSessions(project.ID, 1, 1)
	if err != nil || page.Total != len(ids) {
		t.Fatalf("dispatch created a collection snapshot: page=%+v err=%v", page, err)
	}
}

func TestReconWatchHistoryEmptyAndUnknownProjects(t *testing.T) {
	project, _ := newReconWatchHistoryFixture(t, 0)
	srv := &server{dbReady: true}
	response := httptest.NewRecorder()
	srv.handleAssetTimeline(response, httptest.NewRequest(http.MethodGet, "/timeline", nil), project.ID)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"snapshots":[]`) {
		t.Fatalf("empty timeline compatibility: %d %s", response.Code, response.Body.String())
	}
	request, err := buildReconWatchRequest(context.Background(), project.ID, projectAutoJSPolicy{roots: []string{"example.test"}}, reconWatchSettings{})
	if err != nil || !reflect.DeepEqual(request.Targets, []string{"example.test"}) {
		t.Fatalf("empty history roots=%v err=%v", request.Targets, err)
	}
	unknown := httptest.NewRecorder()
	srv.handleAssetTimeline(unknown, httptest.NewRequest(http.MethodGet, "/timeline", nil), project.ID+1000)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown project status=%d: %s", unknown.Code, unknown.Body.String())
	}
	method := httptest.NewRecorder()
	srv.handleAssetTimeline(method, httptest.NewRequest(http.MethodPost, "/timeline", nil), project.ID)
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("timeline method status=%d", method.Code)
	}
	assertReconWatchHistoryDidNotStartTasks(t, project.ID)
}

func assertReconWatchHistoryDidNotStartTasks(t *testing.T, projectID int) {
	t.Helper()
	plan, err := core.GetReconWatch(projectID)
	if err != nil || plan.Enabled || plan.NextRunAt != 0 || plan.LastRunID != "" {
		t.Fatalf("history read changed default watch: plan=%+v err=%v", plan, err)
	}
	(&server{dbReady: true}).dispatchDueReconWatches(time.Now().Add(48 * time.Hour))
	checkpoints, err := core.ListRunningTaskCheckpoints()
	if err != nil || len(checkpoints) != 0 {
		t.Fatalf("disabled watch started a task: checkpoints=%v err=%v", checkpoints, err)
	}
}
