package chaos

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

func TestChaosDefaultAndZeroDoNotReinstateFiveHundredLimit(t *testing.T) {
	names := []string{}
	for index := 0; index < 620; index++ {
		names = append(names, fmt.Sprintf("h%d", index))
	}
	body, _ := json.Marshal(map[string]any{"subdomains": names})
	for _, test := range []struct {
		options []source.SearchOption
		want    int
	}{
		{nil, 620}, {[]source.SearchOption{source.WithMaxAssets(0)}, 620}, {[]source.SearchOption{source.WithMaxAssets(2)}, 2},
	} {
		s := NewChaos()
		s.SetKey("fixture")
		s.client = req.C()
		s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(body))), Request: request}, nil
		})
		assets, err := s.Search(context.Background(), "example.test", test.options...)
		if err != nil || len(assets) != test.want {
			t.Fatalf("got %d want %d err=%v", len(assets), test.want, err)
		}
	}
}
