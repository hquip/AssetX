package ct_log

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/hquip/agent_ai/pkg/source"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/imroc/req/v3"
)

type responseTransport func(*http.Request) (*http.Response, error)

func (fn responseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestCTZeroCountLimitKeepsMoreThanFiveHundred(t *testing.T) {
	items := []map[string]any{}
	for index := 0; index < 620; index++ {
		items = append(items, map[string]any{"name_value": fmt.Sprintf("h%d.example.test", index)})
	}
	body, _ := json.Marshal(items)
	for _, limit := range []int{0, 3} {
		s := NewCTLog()
		s.client = req.C()
		s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body))), Request: request}, nil
		})
		assets, err := s.Search(context.Background(), "example.test", source.WithMaxAssets(limit))
		want := 620
		if limit > 0 {
			want = limit
		}
		if err != nil || len(assets) != want {
			t.Fatalf("limit %d: got %d want %d err=%v", limit, len(assets), want, err)
		}
	}
}

func TestCTServiceFailuresAreNotSuccessfulEmptyResults(t *testing.T) {
	for _, test := range []struct {
		status    int
		body      string
		wantError bool
	}{
		{503, "upstream unavailable", true},
		{429, "too many requests", true},
		{200, "<html>error</html>", true},
		{200, `{"error":"unavailable"}`, true},
		{200, `[]`, false},
	} {
		s := NewCTLog()
		s.client = req.C()
		calls := 0
		s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: test.status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(test.body)), Request: request}, nil
		})
		assets, err := s.Search(context.Background(), "example.test")
		if (err != nil) != test.wantError || len(assets) != 0 {
			t.Fatalf("status %d: result=%d err=%v", test.status, len(assets), err)
		}
		if calls > 2 {
			t.Fatalf("unexpected additional request attempts: %d", calls)
		}
	}
}
