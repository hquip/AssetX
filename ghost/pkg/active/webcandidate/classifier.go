// Package webcandidate classifies HTTP probe observations before more
// expensive HTML and JavaScript crawling is scheduled.
package webcandidate

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/url"
	"strings"
)

const maxSniffBytes = 8192

// Reason is a stable, machine-readable explanation for a classification.
type Reason string

const (
	ReasonHTTPResponse          Reason = "http_response"
	ReasonNoHTTPResponse        Reason = "no_http_response"
	ReasonTransportError        Reason = "transport_error"
	ReasonRedirect              Reason = "redirect"
	ReasonNoContentStatus       Reason = "no_content_status"
	ReasonNoBody                Reason = "no_body"
	ReasonHTMLContentType       Reason = "html_content_type"
	ReasonHTMLBody              Reason = "html_body"
	ReasonJavaScriptContentType Reason = "javascript_content_type"
	ReasonJavaScriptURL         Reason = "javascript_url"
	ReasonJavaScriptBody        Reason = "javascript_body"
	ReasonUnsupportedBody       Reason = "unsupported_body"
)

// Observation is the common subset exposed by httpx results and jscrawl
// pages. Body may be omitted when only probe metadata is retained; in that
// case BodyLength still records whether a non-empty response was observed.
type Observation struct {
	URL            string
	StatusCode     int
	ContentType    string
	Body           []byte
	BodyLength     int64
	TransportError string
}

// Classification determines whether the web service responded and whether
// the URL is useful input for HTML/JavaScript intelligence collection.
// DirectJavaScript distinguishes a script body from an HTML page that may
// reference scripts. Redirect-only candidates are neither kind; the crawler
// should follow them to their final response.
type Classification struct {
	Alive            bool
	JSCandidate      bool
	DirectJavaScript bool
	Reasons          []Reason
}

// Classify applies status, transport, media-type, URL, and bounded body-sniff
// signals. A valid HTTP response remains alive even when reading its body
// produced an error. Transport failures without a response are not alive.
func Classify(observation Observation) Classification {
	classification := Classification{}
	if !validHTTPStatus(observation.StatusCode) {
		classification.Reasons = append(classification.Reasons, ReasonNoHTTPResponse)
		if strings.TrimSpace(observation.TransportError) != "" {
			classification.Reasons = append(classification.Reasons, ReasonTransportError)
		}
		return classification
	}

	classification.Alive = true
	classification.Reasons = append(classification.Reasons, ReasonHTTPResponse)
	if strings.TrimSpace(observation.TransportError) != "" {
		classification.Reasons = append(classification.Reasons, ReasonTransportError)
	}

	if redirectCandidateStatus(observation.StatusCode) {
		classification.JSCandidate = true
		classification.Reasons = append(classification.Reasons, ReasonRedirect)
		return classification
	}
	if observation.StatusCode == 204 || observation.StatusCode == 304 {
		classification.Reasons = append(classification.Reasons, ReasonNoContentStatus)
		return classification
	}

	bodyLength := observation.BodyLength
	if actual := int64(len(observation.Body)); actual > bodyLength {
		bodyLength = actual
	}
	if bodyLength <= 0 {
		classification.Reasons = append(classification.Reasons, ReasonNoBody)
		return classification
	}

	mediaType := normalizeMediaType(observation.ContentType)
	sample := bodySample(observation.Body)
	htmlType := isHTMLMediaType(mediaType)
	jsType := isJavaScriptMediaType(mediaType)
	htmlBody := looksLikeHTML(sample)
	jsURL := hasJavaScriptPath(observation.URL)
	jsBody := looksLikeJavaScript(sample)

	if htmlType || htmlBody {
		classification.JSCandidate = true
		if htmlType {
			classification.Reasons = append(classification.Reasons, ReasonHTMLContentType)
		}
		if htmlBody {
			classification.Reasons = append(classification.Reasons, ReasonHTMLBody)
		}
		return classification
	}

	// Explicit binary media types override a misleading .js suffix or random
	// script-like byte sequence. Generic text/octet-stream types are allowed
	// because many CDNs serve JavaScript with those fallback content types.
	if isExplicitBinaryMediaType(mediaType) || isStructuredDataMediaType(mediaType) {
		classification.Reasons = append(classification.Reasons, ReasonUnsupportedBody)
		return classification
	}

	if jsType || jsURL || jsBody {
		classification.JSCandidate = true
		classification.DirectJavaScript = true
		if jsType {
			classification.Reasons = append(classification.Reasons, ReasonJavaScriptContentType)
		}
		if jsURL {
			classification.Reasons = append(classification.Reasons, ReasonJavaScriptURL)
		}
		if jsBody {
			classification.Reasons = append(classification.Reasons, ReasonJavaScriptBody)
		}
		return classification
	}

	classification.Reasons = append(classification.Reasons, ReasonUnsupportedBody)
	return classification
}

func validHTTPStatus(status int) bool {
	return status >= 100 && status <= 599
}

func redirectCandidateStatus(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	default:
		return false
	}
}

func normalizeMediaType(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return ""
	}
	if parsed, _, err := mime.ParseMediaType(value); err == nil {
		return strings.ToLower(parsed)
	}
	if separator := strings.IndexByte(value, ';'); separator >= 0 {
		value = value[:separator]
	}
	return strings.TrimSpace(value)
}

func isHTMLMediaType(mediaType string) bool {
	return mediaType == "text/html" || mediaType == "application/xhtml+xml" ||
		strings.HasSuffix(mediaType, "+html")
}

func isJavaScriptMediaType(mediaType string) bool {
	switch mediaType {
	case "application/javascript", "application/ecmascript", "application/x-javascript",
		"text/javascript", "text/ecmascript", "text/jscript":
		return true
	default:
		return strings.HasSuffix(mediaType, "+javascript")
	}
}

func isExplicitBinaryMediaType(mediaType string) bool {
	if strings.HasPrefix(mediaType, "image/") || strings.HasPrefix(mediaType, "audio/") ||
		strings.HasPrefix(mediaType, "video/") || strings.HasPrefix(mediaType, "font/") {
		return true
	}
	switch mediaType {
	case "application/pdf", "application/zip", "application/gzip", "application/x-gzip",
		"application/x-rar-compressed", "application/x-7z-compressed", "application/wasm":
		return true
	default:
		return false
	}
}

func isStructuredDataMediaType(mediaType string) bool {
	return mediaType == "application/json" || mediaType == "text/json" ||
		strings.HasSuffix(mediaType, "+json")
}

func hasJavaScriptPath(rawURL string) bool {
	value := strings.TrimSpace(rawURL)
	if parsed, err := url.Parse(value); err == nil && parsed.Path != "" {
		value = parsed.Path
	} else {
		if separator := strings.IndexAny(value, "?#"); separator >= 0 {
			value = value[:separator]
		}
	}
	value = strings.ToLower(value)
	return strings.HasSuffix(value, ".js") || strings.HasSuffix(value, ".mjs") ||
		strings.HasSuffix(value, ".cjs")
}

func bodySample(body []byte) []byte {
	if len(body) > maxSniffBytes {
		body = body[:maxSniffBytes]
	}
	return bytes.TrimSpace(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf}))
}

func looksLikeHTML(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body))
	if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") {
		return true
	}
	for _, marker := range []string{"<head", "<body", "<script", "<title", "<form"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func looksLikeJavaScript(body []byte) bool {
	if len(body) == 0 || body[0] == '<' || json.Valid(body) {
		return false
	}
	value := strings.TrimSpace(string(body))
	lower := strings.ToLower(value)
	for _, prefix := range []string{
		"\"use strict\"", "'use strict'", "import ", "export ", "function ",
		"async function ", "const ", "let ", "var ", "class ", "(()=>", "(function",
		"!function", "define(", "require(", "window.", "document.", "self.webpackchunk",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, marker := range []string{
		"//# sourcemappingurl=", "/*# sourcemappingurl=", "xmlhttprequest", "fetch(",
		"axios.", "webpackjsonp", ".webpackchunk",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
