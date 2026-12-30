package jscrawl

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/archivehttp"
)

// These classifications describe the provider fetch, never the original HTTP
// status embedded in a historical WARC record.
type ArchiveFailureSummary struct {
	Successful  int  `json:"successful"`
	Permission  int  `json:"permission"`
	Unavailable int  `json:"unavailable"`
	Temporary   int  `json:"temporary"`
	Other       int  `json:"other"`
	Retryable   bool `json:"retryable"`
}

var archiveHTTPCode = regexp.MustCompile(`(?i)archive(?: snapshot)? HTTP status (\d{3})`)

func ArchiveErrorKind(page *Page) string {
	if page == nil {
		return "other"
	}
	if page.Err == "" {
		return "success"
	}
	if page.ArchiveErrorKind != "" {
		return page.ArchiveErrorKind
	}
	message := strings.ToLower(page.Err)
	if match := archiveHTTPCode.FindStringSubmatch(message); len(match) > 1 {
		status, _ := strconv.Atoi(match[1])
		switch {
		case status == 401 || status == 403:
			return "permission"
		case status == 404 || status == 410 || status == 451:
			return "unavailable"
		case status == 429 || status >= 500 && status <= 599:
			return "temporary"
		}
	}
	for _, term := range []string{"timeout", "deadline", "connection reset", "connection refused", "unexpected eof", "tls handshake"} {
		if strings.Contains(message, term) {
			return "temporary"
		}
	}
	if message == "eof" || strings.HasSuffix(message, ": eof") {
		return "temporary"
	}
	return "other"
}
func SummarizeArchiveFailures(pages []*Page) ArchiveFailureSummary {
	s := ArchiveFailureSummary{}
	for _, p := range pages {
		switch ArchiveErrorKind(p) {
		case "success":
			s.Successful++
		case "permission":
			s.Permission++
		case "unavailable":
			s.Unavailable++
		case "temporary":
			s.Temporary++
		default:
			s.Other++
		}
	}
	s.Retryable = s.Temporary > 0
	return s
}
func setArchiveFetchError(page *Page, status int, err error) {
	var e *archivehttp.StatusError
	if errors.As(err, &e) && status == 0 {
		status = e.Status
	}
	page.ArchiveFetchStatus = status
	page.Err = err.Error()
	page.ArchiveErrorKind = ArchiveErrorKind(page)
	page.ArchiveRetryable = page.ArchiveErrorKind == "temporary"
	if e != nil && !e.RetryAt.IsZero() {
		page.ArchiveRetryAfter = e.RetryAt.UTC().Format(time.RFC3339)
	}
}
