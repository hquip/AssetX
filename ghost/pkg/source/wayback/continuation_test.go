package wayback

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestContinuationReplaysUntilDurableAcknowledgmentAndReadsEveryPage(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		page := r.URL.Query().Get("resumeKey")
		if page == "" {
			page = "1"
		}
		next := ""
		if page == "1" {
			next = "2"
		}
		if page == "2" {
			next = "3"
		}
		rows := [][]string{{"original", "timestamp", "mimetype", "statuscode", "digest"}, {"https://example.test/api/" + page, "20260101010101", "application/json", "200", "DIGEST-" + page}}
		if next != "" {
			rows = append(rows, []string{next})
		}
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer server.Close()
	wb := New()
	if err := wb.SetConfig(map[string]any{"cdx_endpoint": server.URL, "continuation_pages": 1, "continuation_dir": t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	first, err := wb.Search(context.Background(), "example.test")
	if err == nil || !strings.Contains(err.Error(), continuationPrefix) {
		t.Fatalf("first batch did not retain continuation: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("batch was not bounded")
	}
	replay, err := wb.Search(context.Background(), "example.test")
	if err == nil || calls.Load() != 1 || len(replay) != len(first) || replay[0].URL != first[0].URL {
		t.Fatal("unacknowledged batch was skipped or refetched")
	}
	if err = CommitContinuationAssets(first); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{first[0].URL: true}
	for i := 2; i <= 3; i++ {
		batch, err := wb.Search(context.Background(), "example.test")
		if i == 2 && err == nil {
			t.Fatal("second batch lost continuation")
		}
		if i == 3 && err != nil {
			t.Fatal(err)
		}
		seen[batch[0].URL] = true
		if err = CommitContinuationAssets(batch); err != nil {
			t.Fatal(err)
		}
	}
	state, err := readContinuation(wb.continuationPath("example.test"))
	if err != nil || !state.Complete || state.Pending != "" || state.Next != "" || len(seen) != 3 || calls.Load() != 3 {
		t.Fatalf("full traversal was truncated or not committed: %+v %v calls=%d urls=%d", state, err, calls.Load(), len(seen))
	}
}
