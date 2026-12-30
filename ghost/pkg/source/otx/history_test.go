package otx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestURLPagesKeepDistinctPathsOnSameHostname(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/passive_dns") {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Query().Get("page") {
		case "1":
			fmt.Fprint(w, `{"url_list":[{"url":"https://api.example.test/api/one?id=1"},{"url":"https://example.test.evil/api/other"}],"has_next":true}`)
		case "2":
			fmt.Fprint(w, `{"url_list":[{"url":"https://api.example.test/api/two?id=2"}],"has_next":false}`)
		default:
			t.Error("unexpected page")
		}
	}))
	defer srv.Close()
	s := NewOTX()
	s.endpoint = srv.URL
	s.client.CacheDir = t.TempDir()
	s.client.Interval = 0
	assets, err := s.Search(context.Background(), "example.test")
	if err != nil || len(assets) != 2 || assets[0].URL == assets[1].URL {
		t.Fatalf("distinct paths lost: %v %v", assets, err)
	}
}
