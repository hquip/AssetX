package core

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func newSessionHistoryFixture(t *testing.T, count int) (Project, []int) {
	t.Helper()
	useTemporaryStorage(t)
	if err := InitDB(); err != nil {
		t.Fatal(err)
	}
	project, err := CreateProject("session history", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	other, err := CreateProject("other sessions", "bug_bounty", "", "active")
	if err != nil {
		t.Fatal(err)
	}
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	type entry struct {
		id      int
		created string
	}
	var entries []entry
	// Include equal timestamps, legacy formats, and unparseable times. The
	// cursor must use database ordering even when parsing yields a zero time.
	timestamps := []string{"2026-01-01T00:00:00Z", "2026-02-01 00:00:00", "invalid-time", ""}
	for index := 0; index < count; index++ {
		created := timestamps[index%len(timestamps)]
		result, err := tx.Exec(`INSERT INTO sessions(project_id,name,query,targets,asset_count,meta,created_at)
			VALUES(?,?,'','',1,'{}',?)`, project.ID, fmt.Sprintf("snapshot-%d", index), created)
		if err != nil {
			t.Fatal(err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry{id: int(id), created: created})
		data := fmt.Sprintf(`{"url":"https://snapshot-%d.example.test/"}`, id)
		if _, err := tx.Exec(`INSERT INTO assets(session_id,data,is_raw,created_at) VALUES(?,?,0,?)`, id, data, created); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO assets(session_id,data,is_raw,created_at) VALUES(?,'{"url":"https://raw.example.test/"}',1,?)`, id, created); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO sessions(project_id,name,query,targets,asset_count,meta,created_at)
			VALUES(?,'foreign','','',0,'{}',?), (NULL,'unscoped','','',0,'{}',?)`, other.ID, created, created); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].created == entries[j].created {
			return entries[i].id > entries[j].id
		}
		return entries[i].created > entries[j].created
	})
	ids := make([]int, 0, len(entries))
	for _, entry := range entries {
		ids = append(ids, entry.id)
	}
	return project, ids
}

func TestWalkProjectSessionHistoryPagination(t *testing.T) {
	for _, test := range []struct {
		name     string
		count    int
		pageSize int
	}{
		{"empty", 0, 2},
		{"single", 1, 1},
		{"one_per_page", 9, 1},
		{"exact_multiple", 12, 3},
		{"partial_last_page", 13, 3},
		{"default_size", 61, 0},
		{"negative_size", 31, -1},
		{"bounded_size_is_not_history_limit", 205, 500},
	} {
		t.Run(test.name, func(t *testing.T) {
			project, want := newSessionHistoryFixture(t, test.count)
			got := make([]int, 0)
			err := WalkProjectSessionHistory(context.Background(), project.ID, test.pageSize, func(session Session, assets []*models.Asset) error {
				if session.ProjectID == nil || *session.ProjectID != project.ID {
					t.Fatalf("session outside project: %+v", session)
				}
				if len(assets) != 1 || assets[0].URL != fmt.Sprintf("https://snapshot-%d.example.test/", session.ID) {
					t.Fatalf("deduplicated snapshot %d observations=%+v", session.ID, assets)
				}
				got = append(got, session.ID)
				return nil
			})
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("history IDs=%v want=%v err=%v", got, want, err)
			}
		})
	}
}

func TestWalkProjectSessionHistoryKeepsConsistentViewAcrossPages(t *testing.T) {
	project, want := newSessionHistoryFixture(t, 9)
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	var got []int
	err = WalkProjectSessionHistory(context.Background(), project.ID, 2, func(session Session, assets []*models.Asset) error {
		got = append(got, session.ID)
		if len(assets) != 1 || assets[0].URL != fmt.Sprintf("https://snapshot-%d.example.test/", session.ID) {
			t.Fatalf("observations changed during traversal: session=%d assets=%+v", session.ID, assets)
		}
		if len(got) == 1 {
			// Delete the first page's cursor and an unvisited snapshot, change an
			// older observation, and add a newest snapshot between page reads.
			tx, err := db.Begin()
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`DELETE FROM sessions WHERE id IN (?,?)`, want[1], want[4]); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE assets SET data='{"url":"https://changed.example.test/"}' WHERE session_id=?`, want[len(want)-1]); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO sessions(project_id,name,query,targets,asset_count,meta,created_at)
				VALUES(?,'concurrent','','',0,'{}','zz-newest')`, project.ID); err != nil {
				return err
			}
			return tx.Commit()
		}
		return nil
	})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("concurrent pagination history=%v want=%v err=%v", got, want, err)
	}
	page, err := ListProjectSessions(project.ID, 1, 20)
	if err != nil || page.Total != len(want)-1 || page.Items[0].Name != "concurrent" {
		t.Fatalf("concurrent writes did not commit: page=%+v err=%v", page, err)
	}
}

func TestWalkProjectSessionHistoryErrors(t *testing.T) {
	t.Run("project_and_visitor_validation", func(t *testing.T) {
		project, _ := newSessionHistoryFixture(t, 1)
		visitor := func(Session, []*models.Asset) error { t.Fatal("unexpected visit"); return nil }
		for _, id := range []int{0, -1, project.ID + 1000} {
			if err := WalkProjectSessionHistory(context.Background(), id, 2, visitor); !errors.Is(err, ErrProjectNotFound) {
				t.Fatalf("project %d error=%v", id, err)
			}
		}
		if err := WalkProjectSessionHistory(context.Background(), project.ID, 2, nil); err == nil || !strings.Contains(err.Error(), "visitor") {
			t.Fatalf("nil visitor error=%v", err)
		}
	})
	t.Run("visitor_error", func(t *testing.T) {
		project, _ := newSessionHistoryFixture(t, 5)
		cause := errors.New("visitor stopped")
		visits := 0
		err := WalkProjectSessionHistory(context.Background(), project.ID, 2, func(Session, []*models.Asset) error {
			visits++
			return cause
		})
		if !errors.Is(err, cause) || visits != 1 || !strings.Contains(err.Error(), "session") {
			t.Fatalf("visitor visits=%d err=%v", visits, err)
		}
	})
	t.Run("cancellation", func(t *testing.T) {
		project, _ := newSessionHistoryFixture(t, 5)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		visits := 0
		err := WalkProjectSessionHistory(ctx, project.ID, 2, func(Session, []*models.Asset) error {
			visits++
			cancel()
			return nil
		})
		if !errors.Is(err, context.Canceled) || visits != 1 {
			t.Fatalf("canceled traversal visits=%d err=%v", visits, err)
		}
		err = WalkProjectSessionHistory(ctx, project.ID, 2, func(Session, []*models.Asset) error {
			t.Fatal("visited with canceled context")
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("already canceled traversal error=%v", err)
		}
	})
	for _, data := range []string{"broken-json", "null", `"not-an-asset"`} {
		t.Run("bad_observation_"+data, func(t *testing.T) {
			project, ids := newSessionHistoryFixture(t, 5)
			db, err := openDB()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			badID := ids[len(ids)-1]
			if _, err := db.Exec(`UPDATE assets SET data=? WHERE session_id=? AND is_raw=0`, data, badID); err != nil {
				t.Fatal(err)
			}
			visits := 0
			err = WalkProjectSessionHistory(context.Background(), project.ID, 2, func(Session, []*models.Asset) error {
				visits++
				return nil
			})
			if err == nil || visits != len(ids)-1 || !strings.Contains(err.Error(), fmt.Sprintf("session %d", badID)) || !strings.Contains(err.Error(), "decode observation") {
				t.Fatalf("silently skipped observation: visits=%d err=%v", visits, err)
			}
		})
	}
	t.Run("later_page_scan_error", func(t *testing.T) {
		project, ids := newSessionHistoryFixture(t, 5)
		db, err := openDB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`UPDATE sessions SET asset_count='invalid-count' WHERE id=?`, ids[len(ids)-1]); err != nil {
			t.Fatal(err)
		}
		visits := 0
		err = WalkProjectSessionHistory(context.Background(), project.ID, 2, func(Session, []*models.Asset) error {
			visits++
			return nil
		})
		if err == nil || visits != 4 || !strings.Contains(err.Error(), "page 3") || !strings.Contains(err.Error(), "scan session") {
			t.Fatalf("silently skipped page error: visits=%d err=%v", visits, err)
		}
	})
	t.Run("observation_query_error", func(t *testing.T) {
		project, _ := newSessionHistoryFixture(t, 1)
		db, err := openDB()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(`DROP TABLE assets`); err != nil {
			t.Fatal(err)
		}
		err = WalkProjectSessionHistory(context.Background(), project.ID, 2, func(Session, []*models.Asset) error {
			t.Fatal("visited unreadable snapshot")
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "query observations") {
			t.Fatalf("query error=%v", err)
		}
	})
}
