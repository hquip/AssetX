package core

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"
)

func TestCheckpointVisitReleasesReadLockBeforeCallback(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "stream", "queued")
	for i := 0; i < 140; i++ {
		u := fmt.Sprintf("https://example.test/%03d", i)
		if err := SaveProjectJSPageCheckpoint(project.ID, run.ID, u, []byte(`{"page":{"url":"`+u+`","status":200}}`)); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	err := VisitProjectJSPageCheckpoints(project.ID, run.ID, func(cp ProjectJSPageCheckpoint) error {
		if seen[cp.PageURL] {
			t.Fatalf("duplicate page %s", cp.PageURL)
		}
		seen[cp.PageURL] = true
		// A second connection can update while the visitor is consuming a batch.
		_, err := UpdateProjectJSRunProgress(project.ID, run.ID, len(seen), 140, cp.PageURL)
		return err
	})
	if err != nil || len(seen) != 140 {
		t.Fatalf("visit pages=%d error=%v", len(seen), err)
	}
}

func TestWALReaderDoesNotBlockCheckpointWriter(t *testing.T) {
	project := createJSStorageProject(t)
	run := createJSRun(t, project.ID, "wal", "queued")
	reader, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var mode string
	if err = reader.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode=%s err=%v", mode, err)
	}
	tx, err := reader.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var id int
	if err = tx.QueryRow("SELECT id FROM project_js_runs WHERE id=?", run.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, e := UpdateProjectJSRunProgress(project.ID, run.ID, 1, 2, "https://example.test/")
		done <- e
	}()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer blocked behind reader")
	}
}

func TestSessionWriterCannotInvalidateAnotherWriteTransaction(t *testing.T) {
	project := createJSStorageProject(t)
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
	var name string
	if err = tx.QueryRow("SELECT name FROM projects WHERE id=?", project.ID).Scan(&name); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, e := SaveSessionForProject(project.ID, "concurrent", "example.test", "example.test", nil, nil)
		done <- e
	}()
	// Give the other connection a chance to write between this transaction's
	// read and write. It must wait for our commit, not invalidate our snapshot.
	time.Sleep(100 * time.Millisecond)
	if _, err = tx.Exec("UPDATE projects SET description='writer one' WHERE id=?", project.ID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("session writer failed to resume")
	}
}
