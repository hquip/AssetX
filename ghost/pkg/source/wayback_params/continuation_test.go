package wayback_params

import (
	"context"
	"encoding/json"
	"github.com/hquip/agent_ai/pkg/source/wayback"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParameterContinuationKeepsEveryBatchAndDictionary(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("resumeKey")
		if page == "" {
			page = "1"
		}
		rows := [][]string{{"original", "timestamp", "mimetype", "statuscode", "digest"}, {"https://example.test/api?param" + page + "=value", "20260101010101", "application/json", "200", "D" + page}}
		if page == "1" {
			rows = append(rows, []string{"2"})
		}
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer server.Close()
	dir := t.TempDir()
	source := NewWaybackParams()
	if err := source.SetConfig(map[string]any{"cdx_endpoint": server.URL, "continuation_pages": 1, "continuation_dir": filepath.Join(dir, "cursor"), "continuation_kind": "wayback_params", "out_dir": filepath.Join(dir, "words")}); err != nil {
		t.Fatal(err)
	}
	first, err := source.Search(context.Background(), "example.test")
	if err == nil || wayback.ContinuationMarker(first) == "" {
		t.Fatal("derived batch lost durable acknowledgment")
	}
	if err = wayback.CommitContinuationAssets(first); err != nil {
		t.Fatal(err)
	}
	second, err := source.Search(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err = wayback.CommitContinuationAssets(second); err != nil {
		t.Fatal(err)
	}
	words, err := os.ReadFile(filepath.Join(dir, "words", "example.test.txt"))
	if err != nil || !strings.Contains(string(words), "param1") || !strings.Contains(string(words), "param2") {
		t.Fatalf("later batch replaced prior parameters: %s %v", words, err)
	}
}
