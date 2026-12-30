package wayback_params

import (
	"context"
	"fmt"
	"github.com/hquip/agent_ai/pkg/source"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParameterCollectionUsesAllCDXPages(t *testing.T) {
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		if r.URL.Query().Get("resumeKey") == "" {
			fmt.Fprint(w, `[["original","timestamp","mimetype","statuscode","digest"],["https://example.test/api/one?id=1","20240101010101","application/json","200","a"],["next-page"]]`)
		} else {
			fmt.Fprint(w, `[["original","timestamp","mimetype","statuscode","digest"],["https://example.test/api/two?token=2","20240101010102","application/json","200","b"]]`)
		}
	}))
	defer srv.Close()
	s := NewWaybackParams()
	s.SetConfig(map[string]any{"cdx_endpoint": srv.URL, "write_files": false, "history_cache_dir": t.TempDir()})
	records, err := s.Search(context.Background(), "example.test", source.WithMaxAssets(0))
	if err != nil || len(records) != 2 || pages != 2 {
		t.Fatalf("partial parameter pages=%d count=%d err=%v", pages, len(records), err)
	}
}
