package certspotter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/imroc/req/v3"
)

type responseTransport func(*http.Request) (*http.Response, error)

func (fn responseTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestCertSpotterPreservesDataAndReportsLaterPageFailure(t *testing.T) {
	items := make([]map[string]any, 100)
	for index := range items {
		items[index] = map[string]any{"id": strconv.Itoa(index + 1), "dns_names": []string{"known.example.test"}}
	}
	first, _ := json.Marshal(items)
	s := NewCertSpotter()
	s.client = req.C()
	calls := 0
	s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
		calls++
		status, body := 200, string(first)
		if calls == 2 {
			status, body = 403, `{"error":"access denied"}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})
	assets, err := s.Search(context.Background(), "example.test")
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("failure was suppressed: %v", err)
	}
	if len(assets) != 1 || assets[0].Host != "known.example.test" {
		t.Fatalf("earlier result was discarded: %+v", assets)
	}
	if calls != 2 {
		t.Fatalf("extra requests after failure: %d", calls)
	}
}

func TestCertSpotterMalformedReplyIsNotAnEmptyResult(t *testing.T) {
	for _, body := range []string{`{"error":"invalid"}`, `not json`} {
		s := NewCertSpotter()
		s.client = req.C()
		s.client.GetClient().Transport = responseTransport(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
		})
		assets, err := s.Search(context.Background(), "example.test")
		if err == nil || len(assets) != 0 {
			t.Fatalf("malformed reply accepted: %d %v", len(assets), err)
		}
	}
}
