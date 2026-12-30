package historicalurl

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestClassifyKeepsHighValueHistoricalURLs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		candidate  Candidate
		category   Category
		categories []Category
		reasons    []Reason
	}{
		{
			name: "business JavaScript",
			candidate: Candidate{URL: "https://app.example.test/assets/main.a1b2c3d4.js?v=7", MIMEType: "application/javascript; charset=utf-8", StatusCode: 200,
				Timestamp: "20240102112233", Digest: "ABCDEF"},
			category: CategoryJavaScript, categories: []Category{CategoryJavaScript},
			reasons: []Reason{ReasonJavaScript, ReasonBusinessScript, ReasonHashedChunk, ReasonJavaScriptMIME, ReasonSuccessStatus, ReasonTimestampValid, ReasonDigestPresent},
		},
		{
			name:      "JavaScript source map",
			candidate: Candidate{URL: "https://app.example.test/static/app.js.map", MIMEType: "application/json", StatusCode: 200},
			category:  CategorySourceMap, reasons: []Reason{ReasonSourceMap, ReasonStructuredMIME},
		},
		{
			name:      "Next build manifest JavaScript",
			candidate: Candidate{URL: "https://app.example.test/_next/static/build/_buildManifest.js", MIMEType: "text/javascript", StatusCode: 200},
			category:  CategoryManifest, categories: []Category{CategoryManifest, CategoryJavaScript}, reasons: []Reason{ReasonManifest, ReasonJavaScript},
		},
		{
			name:      "GraphQL endpoint",
			candidate: Candidate{URL: "https://api.example.test/graphql?operationName=Viewer", MIMEType: "application/json", StatusCode: 200},
			category:  CategoryGraphQL, categories: []Category{CategoryGraphQL, CategoryAPI, CategoryParameterized}, reasons: []Reason{ReasonGraphQLPath, ReasonAPIPath, ReasonQueryParameters},
		},
		{
			name:      "restricted auth endpoint",
			candidate: Candidate{URL: "https://example.test/oauth/callback?token=redacted", MIMEType: "text/html", StatusCode: 403},
			category:  CategoryAuth, categories: []Category{CategoryAuth, CategoryParameterized}, reasons: []Reason{ReasonAuthPath, ReasonSensitiveParam, ReasonRestrictedStatus},
		},
		{
			name:      "admin endpoint",
			candidate: Candidate{URL: "https://example.test/admin/console", MIMEType: "text/html", StatusCode: 200},
			category:  CategoryAdmin, reasons: []Reason{ReasonAdminPath},
		},
		{
			name:      "upload endpoint",
			candidate: Candidate{URL: "https://example.test/api/v2/upload", MIMEType: "application/json", StatusCode: 200},
			category:  CategoryUpload, categories: []Category{CategoryUpload, CategoryAPI}, reasons: []Reason{ReasonUploadPath, ReasonAPIPath},
		},
		{
			name:      "parameterized historical page",
			candidate: Candidate{URL: "https://example.test/search?q=invoice&utm_source=archive", MIMEType: "text/html", StatusCode: 200},
			category:  CategoryParameterized, reasons: []Reason{ReasonQueryParameters},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := Classify(test.candidate)
			if !got.Keep {
				t.Fatalf("Classify() rejected high-value URL: %+v", got)
			}
			if got.Category != test.category {
				t.Errorf("category = %q, want %q; decision=%+v", got.Category, test.category, got)
			}
			for _, category := range test.categories {
				if !slices.Contains(got.Categories, category) {
					t.Errorf("categories = %v, missing %q", got.Categories, category)
				}
			}
			for _, reason := range test.reasons {
				if !slices.Contains(got.Reasons, reason) {
					t.Errorf("reasons = %v, missing %q", got.Reasons, reason)
				}
			}
			if got.Score < DefaultKeepThreshold || got.Score > 100 {
				t.Errorf("score = %d, want %d..100", got.Score, DefaultKeepThreshold)
			}
		})
	}
}

func TestClassifyFiltersHistoricalNoise(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		candidate Candidate
		reason    Reason
	}{
		{"image wins over admin path", Candidate{URL: "https://example.test/admin/logo.png", MIMEType: "image/png", StatusCode: 200}, ReasonImageResource},
		{"stylesheet", Candidate{URL: "https://example.test/assets/app.css", MIMEType: "text/css", StatusCode: 200}, ReasonStylesheetResource},
		{"font", Candidate{URL: "https://example.test/static/site.woff2", MIMEType: "font/woff2", StatusCode: 200}, ReasonFontResource},
		{"video", Candidate{URL: "https://example.test/upload/demo.mp4", MIMEType: "video/mp4", StatusCode: 200}, ReasonMediaResource},
		{"known analytics host", Candidate{URL: "https://www.google-analytics.com/analytics.js", MIMEType: "application/javascript", StatusCode: 200}, ReasonAdvertisingOrAnalytics},
		{"local tracking script", Candidate{URL: "https://example.test/assets/gtag.js", MIMEType: "application/javascript", StatusCode: 200}, ReasonAdvertisingOrAnalytics},
		{"public library", Candidate{URL: "https://example.test/vendor/jquery-3.7.1.min.js", MIMEType: "application/javascript", StatusCode: 200}, ReasonPublicLibrary},
		{"ordinary HTML", Candidate{URL: "https://example.test/about", MIMEType: "text/html", StatusCode: 200}, ReasonLowValue},
		{"generic JSON", Candidate{URL: "https://example.test/data/countries.json", MIMEType: "application/json", StatusCode: 200}, ReasonLowValue},
		{"no content status", Candidate{URL: "https://example.test/assets/main.js", MIMEType: "application/javascript", StatusCode: 304}, ReasonNoContentStatus},
		{"invalid URL", Candidate{URL: "not a URL", MIMEType: "text/html", StatusCode: 200}, ReasonInvalidURL},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := Classify(test.candidate)
			if got.Keep {
				t.Fatalf("Classify() kept noise: %+v", got)
			}
			if !slices.Contains(got.Reasons, test.reason) {
				t.Fatalf("reasons = %v, missing %q", got.Reasons, test.reason)
			}
		})
	}
}

func TestClassifyStatusAndMIMEPenalties(t *testing.T) {
	t.Parallel()

	missingScript := Classify(Candidate{URL: "https://example.test/assets/main.js", MIMEType: "text/html", StatusCode: 404})
	if missingScript.Keep || !slices.Contains(missingScript.Reasons, ReasonClientError) || !slices.Contains(missingScript.Reasons, ReasonMIMEMismatch) {
		t.Fatalf("404 HTML script must be deprioritized: %+v", missingScript)
	}

	missingMap := Classify(Candidate{URL: "https://example.test/assets/main.js.map", MIMEType: "application/json", StatusCode: 404})
	if !missingMap.Keep || missingMap.Category != CategorySourceMap {
		t.Fatalf("high-value source-map evidence should survive a 404 penalty: %+v", missingMap)
	}
}

func TestClassifierSuppressesOnlySameCanonicalURLAndDigest(t *testing.T) {
	t.Parallel()
	classifier := NewClassifier()
	first := classifier.Classify(Candidate{
		URL: "HTTPS://EXAMPLE.TEST:443/assets/main.js?utm_source=one&v=1", MIMEType: "application/javascript", StatusCode: 200, Digest: "SHA1:ABC",
	})
	duplicate := classifier.Classify(Candidate{
		URL: "https://example.test/assets/main.js?utm_source=two&v=2", MIMEType: "application/javascript", StatusCode: 200, Digest: "sha1:abc",
	})
	changed := classifier.Classify(Candidate{
		URL: "https://example.test/assets/main.js?v=3", MIMEType: "application/javascript", StatusCode: 200, Digest: "sha1:def",
	})
	differentParameter := classifier.Classify(Candidate{
		URL: "https://example.test/assets/main.js?tenant=one", MIMEType: "application/javascript", StatusCode: 200, Digest: "sha1:abc",
	})

	if !first.Keep || duplicate.Keep || !changed.Keep || !differentParameter.Keep {
		t.Fatalf("unexpected duplicate decisions: first=%+v duplicate=%+v changed=%+v parameter=%+v", first, duplicate, changed, differentParameter)
	}
	if !slices.Contains(duplicate.Reasons, ReasonDuplicateURLDigest) {
		t.Fatalf("duplicate reasons = %v", duplicate.Reasons)
	}

	classifier.Reset()
	if afterReset := classifier.Classify(Candidate{URL: "https://example.test/assets/main.js", MIMEType: "application/javascript", StatusCode: 200, Digest: "sha1:abc"}); !afterReset.Keep {
		t.Fatalf("Reset() retained duplicate state: %+v", afterReset)
	}
}

func TestClassifierConcurrentDuplicateSuppression(t *testing.T) {
	t.Parallel()
	classifier := NewClassifier()
	candidate := Candidate{URL: "https://example.test/assets/app.js", MIMEType: "application/javascript", StatusCode: 200, Digest: "same"}
	var kept atomic.Int32
	var group sync.WaitGroup
	for range 32 {
		group.Add(1)
		go func() {
			defer group.Done()
			if classifier.Classify(candidate).Keep {
				kept.Add(1)
			}
		}()
	}
	group.Wait()
	if got := kept.Load(); got != 1 {
		t.Fatalf("kept %d concurrent duplicates, want 1", got)
	}
}

func TestClassifyUnwrapsRawWaybackSnapshotURL(t *testing.T) {
	t.Parallel()
	got := Classify(Candidate{
		URL:      "https://web.archive.org/web/20240102112233id_/https://api.example.test/v1/users?id=7",
		MIMEType: "application/json", StatusCode: 200,
	})
	if !got.Keep || got.Category != CategoryAPI || got.CanonicalURL != "https://api.example.test/v1/users?id=7" {
		t.Fatalf("Wayback URL classification = %+v", got)
	}
}
