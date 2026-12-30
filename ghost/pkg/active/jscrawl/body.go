package jscrawl

import "io"

// readCrawlBody retains zero-unlimited for HTTP and browser captures,
// including source maps fetched through the shared HTTP client.
func readCrawlBody(body io.Reader, limit int64) ([]byte, error) {
	if limit > 0 {
		body = io.LimitReader(body, limit)
	}
	return io.ReadAll(body)
}
