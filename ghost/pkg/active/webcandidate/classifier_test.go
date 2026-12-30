package webcandidate

import (
	"slices"
	"testing"
)

func TestClassifyResponseMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		observation Observation
		alive       bool
		candidate   bool
		directJS    bool
		reasons     []Reason
	}{
		{
			name: "200 html from retained httpx length",
			observation: Observation{URL: "https://example.test/", StatusCode: 200,
				ContentType: "text/html; charset=utf-8", BodyLength: 1024},
			alive: true, candidate: true, reasons: []Reason{ReasonHTTPResponse, ReasonHTMLContentType},
		},
		{
			name: "201 javascript",
			observation: Observation{URL: "https://example.test/app", StatusCode: 201,
				ContentType: "Application/JavaScript; charset=UTF-8", Body: []byte(`const api = "/v1";`)},
			alive: true, candidate: true, directJS: true,
			reasons: []Reason{ReasonJavaScriptContentType, ReasonJavaScriptBody},
		},
		{
			name: "204 is alive without crawlable body",
			observation: Observation{URL: "https://example.test/empty", StatusCode: 204,
				ContentType: "text/html", BodyLength: 100},
			alive: true, reasons: []Reason{ReasonNoContentStatus},
		},
		{
			name: "206 generic content on js url",
			observation: Observation{URL: "https://cdn.test/chunk.MJS?v=2", StatusCode: 206,
				ContentType: "application/octet-stream", BodyLength: 10},
			alive: true, candidate: true, directJS: true, reasons: []Reason{ReasonJavaScriptURL},
		},
		{
			name:        "301 empty redirect is a crawl seed",
			observation: Observation{URL: "http://example.test/", StatusCode: 301},
			alive:       true, candidate: true, reasons: []Reason{ReasonRedirect},
		},
		{
			name: "308 response remains alive with transport error",
			observation: Observation{URL: "http://example.test/", StatusCode: 308,
				TransportError: "redirect policy stopped"},
			alive: true, candidate: true, reasons: []Reason{ReasonTransportError, ReasonRedirect},
		},
		{
			name: "304 is alive but not crawlable",
			observation: Observation{URL: "https://example.test/app.js", StatusCode: 304,
				BodyLength: 100},
			alive: true, reasons: []Reason{ReasonNoContentStatus},
		},
		{
			name: "401 html login body",
			observation: Observation{URL: "https://example.test/login", StatusCode: 401,
				ContentType: "text/html", BodyLength: 512},
			alive: true, candidate: true, reasons: []Reason{ReasonHTMLContentType},
		},
		{
			name: "403 body sniff without content type",
			observation: Observation{URL: "https://example.test/", StatusCode: 403,
				Body: []byte(`<html><head><script src="/blocked.js"></script></head></html>`)},
			alive: true, candidate: true, reasons: []Reason{ReasonHTMLBody},
		},
		{
			name: "405 empty response",
			observation: Observation{URL: "https://example.test/", StatusCode: 405,
				ContentType: "text/html"},
			alive: true, reasons: []Reason{ReasonNoBody},
		},
		{
			name: "429 javascript error page",
			observation: Observation{URL: "https://example.test/throttle", StatusCode: 429,
				ContentType: "text/javascript", BodyLength: 42},
			alive: true, candidate: true, directJS: true, reasons: []Reason{ReasonJavaScriptContentType},
		},
		{
			name: "404 html is still useful",
			observation: Observation{URL: "https://example.test/missing", StatusCode: 404,
				ContentType: "text/plain", Body: []byte(`<!doctype html><script src="/app.js"></script>`)},
			alive: true, candidate: true, reasons: []Reason{ReasonHTMLBody},
		},
		{
			name: "500 html is still useful",
			observation: Observation{URL: "https://example.test/", StatusCode: 500,
				ContentType: "application/xhtml+xml", BodyLength: 300},
			alive: true, candidate: true, reasons: []Reason{ReasonHTMLContentType},
		},
		{
			name: "503 sniffed html with partial read",
			observation: Observation{URL: "https://example.test/", StatusCode: 503,
				ContentType: "text/plain", Body: []byte(`<html><body>retry</body></html>`), TransportError: "unexpected EOF"},
			alive: true, candidate: true, reasons: []Reason{ReasonTransportError, ReasonHTMLBody},
		},
		{
			name: "502 json is alive but not a js seed",
			observation: Observation{URL: "https://api.example.test/status", StatusCode: 502,
				ContentType: "application/json", Body: []byte(`{"error":"upstream"}`)},
			alive: true, reasons: []Reason{ReasonUnsupportedBody},
		},
		{
			name:        "101 switching protocols",
			observation: Observation{URL: "https://example.test/socket", StatusCode: 101},
			alive:       true, reasons: []Reason{ReasonNoBody},
		},
		{
			name: "status zero transport failure",
			observation: Observation{URL: "https://offline.test/", StatusCode: 0,
				TransportError: "dial timeout"},
			reasons: []Reason{ReasonNoHTTPResponse, ReasonTransportError},
		},
		{
			name:        "invalid status is not a response",
			observation: Observation{URL: "https://broken.test/", StatusCode: 700, BodyLength: 100},
			reasons:     []Reason{ReasonNoHTTPResponse},
		},
		{
			name: "200 empty response",
			observation: Observation{URL: "https://example.test/", StatusCode: 200,
				ContentType: "text/html"},
			alive: true, reasons: []Reason{ReasonNoBody},
		},
		{
			name: "plain text javascript body",
			observation: Observation{URL: "https://example.test/bundle", StatusCode: 200,
				ContentType: "text/plain", Body: []byte(`fetch("/api/users").then(render);`)},
			alive: true, candidate: true, directJS: true, reasons: []Reason{ReasonJavaScriptBody},
		},
		{
			name: "json mentioning fetch is not javascript",
			observation: Observation{URL: "https://api.example.test/config", StatusCode: 200,
				ContentType: "application/json", Body: []byte(`{"example":"fetch(/api)"}`)},
			alive: true, reasons: []Reason{ReasonUnsupportedBody},
		},
		{
			name: "json content type overrides js suffix",
			observation: Observation{URL: "https://api.example.test/config.js", StatusCode: 200,
				ContentType: "application/problem+json", Body: []byte(`{"error":"not a script"}`)},
			alive: true, reasons: []Reason{ReasonUnsupportedBody},
		},
		{
			name: "explicit image overrides js url",
			observation: Observation{URL: "https://example.test/not-really.js", StatusCode: 200,
				ContentType: "image/png", Body: []byte("const fake = true")},
			alive: true, reasons: []Reason{ReasonUnsupportedBody},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := Classify(test.observation)
			if got.Alive != test.alive || got.JSCandidate != test.candidate || got.DirectJavaScript != test.directJS {
				t.Fatalf("Classify() = %+v, want alive=%t candidate=%t directJS=%t",
					got, test.alive, test.candidate, test.directJS)
			}
			for _, reason := range test.reasons {
				if !slices.Contains(got.Reasons, reason) {
					t.Errorf("Classify() reasons = %v, missing %q", got.Reasons, reason)
				}
			}
		})
	}
}

func TestClassifyBodyLengthUsesActualBody(t *testing.T) {
	t.Parallel()
	got := Classify(Observation{
		URL: "https://example.test/", StatusCode: 403, BodyLength: -1,
		Body: []byte("\xef\xbb\xbf  <script src='/app.js'></script>"),
	})
	if !got.Alive || !got.JSCandidate || got.DirectJavaScript {
		t.Fatalf("Classify() = %+v", got)
	}
	if !slices.Contains(got.Reasons, ReasonHTMLBody) {
		t.Fatalf("Classify() reasons = %v, want %q", got.Reasons, ReasonHTMLBody)
	}
}
