package subdomaincenter

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/hquip/agent_ai/pkg/source"
	"github.com/imroc/req/v3"
)

type responseTransport func(*http.Request) (*http.Response, error)

func (fn responseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestSubdomainCenterRetainsCompleteResponseAndReportsFailures(t *testing.T) {
	names := []string{}
	for index := 0; index < 5101; index++ {
		names = append(names, fmt.Sprintf("h%d.example.test", index))
	}
	body, _ := json.Marshal(names)
	for _, test := range []struct {
		status      int
		body        string
		limit, want int
		failed      bool
	}{
		{200, string(body), 0, 5101, false}, {200, string(body), 3, 3, false},
		{503, `[]`, 0, 0, true}, {200, `{"error":"bad"}`, 0, 0, true},
	} {
		s := NewSubdomainCenter()
		s.client = req.C()
		s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: test.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(test.body)), Request: request}, nil
		})
		assets, err := s.Search(context.Background(), "example.test", source.WithMaxAssets(test.limit))
		if (err != nil) != test.failed || len(assets) != test.want {
			t.Fatalf("got %d want %d err=%v", len(assets), test.want, err)
		}
	}
}
