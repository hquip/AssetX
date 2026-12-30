package certspotter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

func TestUnlimitedReadsShortPagesUntilEmpty(t *testing.T) {
	for _, limit := range []int{0, 7} {
		s := NewCertSpotter()
		s.client = req.C()
		calls := 0
		s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
			calls++
			page := 0
			if after := request.URL.Query().Get("after"); after != "" {
				page, _ = strconv.Atoi(after)
			}
			items := []map[string]any{}
			if page < 61 {
				names := []string{}
				for index := 0; index < 10; index++ {
					names = append(names, fmt.Sprintf("s%d.example.test", page*10+index))
				}
				items = append(items, map[string]any{"id": strconv.Itoa(page + 1), "dns_names": names})
			}
			body, _ := json.Marshal(items)
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body))), Request: request}, nil
		})
		assets, err := s.Search(context.Background(), "example.test", source.WithMaxAssets(limit))
		if err != nil {
			t.Fatal(err)
		}
		if limit == 0 && (len(assets) != 610 || calls != 62) {
			t.Fatalf("hidden row/page cutoff: assets=%d requests=%d", len(assets), calls)
		}
		if limit > 0 && (len(assets) != limit || calls != 1) {
			t.Fatalf("explicit positive limit ignored: assets=%d requests=%d", len(assets), calls)
		}
	}
}

func TestRepeatedPaginationCursorStopsWithPartialResults(t *testing.T) {
	s := NewCertSpotter()
	s.client = req.C()
	calls := 0
	s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`[{"id":"same","dns_names":["known.example.test"]}]`)), Request: request}, nil
	})
	assets, err := s.Search(context.Background(), "example.test")
	if err == nil || !strings.Contains(err.Error(), "cursor") || len(assets) != 1 || calls != 2 {
		t.Fatalf("repeated page was not detected: assets=%d calls=%d err=%v", len(assets), calls, err)
	}
}
