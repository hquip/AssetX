package jscrawl

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/archivehttp"
	"github.com/hquip/agent_ai/pkg/source/historicalurl"
)

// Archive bodies are cached separately from the queryable crawl checkpoints.
// No target credentials are sent to an archive provider.
func fetchArchive(ctx context.Context, cfg *Config, snapshot HistoricalSnapshot) ([]byte, int, string, error) {
	client := archivehttp.New()
	client.HTTP.Timeout = cfg.Timeout
	client.Retries = cfg.MaxRetries
	client.WaitForCooldown = true
	headers := http.Header{}
	client.HTTP.Transport = buildClient(cfg).Transport
	parsed, _ := url.Parse(snapshot.SnapshotURL)
	if snapshot.Provider == "urlscan" && parsed != nil && strings.EqualFold(parsed.Hostname(), "urlscan.io") && cfg.ArchiveKeys["urlscan"] != "" {
		headers.Set("API-Key", cfg.ArchiveKeys["urlscan"])
	}
	if snapshot.Transport == "warc" {
		if snapshot.Offset < 0 || snapshot.Length <= 0 || snapshot.Offset > int64(^uint64(0)>>1)-snapshot.Length {
			return nil, 0, "", fmt.Errorf("invalid WARC byte range")
		}
		headers.Set("Range", fmt.Sprintf("bytes=%d-%d", snapshot.Offset, snapshot.Offset+snapshot.Length-1))
	}
	result, err := client.Get(ctx, snapshot.SnapshotURL, headers, nil)
	if err != nil {
		status := 0
		if result != nil {
			status = result.Status
		}
		return nil, status, "", err
	}
	if snapshot.Transport == "warc" {
		if result.Status != http.StatusPartialContent || int64(len(result.Body)) != snapshot.Length {
			return nil, result.Status, "", fmt.Errorf("archive did not return the requested WARC byte range")
		}
		return decodeWARC(result.Body, cfg.MaxBodyBytes, snapshot.URL)
	}
	if cfg.MaxBodyBytes > 0 && int64(len(result.Body)) > cfg.MaxBodyBytes {
		return nil, result.Status, result.ContentType, fmt.Errorf("archive body exceeds configured body size")
	}
	return result.Body, result.Status, result.ContentType, nil
}

func decodeWARC(data []byte, maxBody int64, expected ...string) ([]byte, int, string, error) {
	var input io.Reader = bytes.NewReader(data)
	if len(data) > 1 && data[0] == 0x1f && data[1] == 0x8b {
		reader, err := gzip.NewReader(input)
		if err != nil {
			return nil, 0, "", err
		}
		defer reader.Close()
		input = reader
	}
	r := bufio.NewReader(input)
	version, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(version, "WARC/") {
		return nil, 0, "", fmt.Errorf("invalid WARC response record")
	}
	h, err := textproto.NewReader(r).ReadMIMEHeader()
	if err != nil {
		return nil, 0, "", err
	}
	if h.Get("WARC-Type") != "response" {
		return nil, 0, "", fmt.Errorf("WARC record is not an HTTP response")
	}
	if len(expected) > 0 {
		a := historicalurl.Classify(historicalurl.Candidate{URL: h.Get("WARC-Target-URI")}).CanonicalURL
		b := historicalurl.Classify(historicalurl.Candidate{URL: expected[0]}).CanonicalURL
		if a == "" || a != b {
			return nil, 0, "", fmt.Errorf("WARC record does not match indexed URL")
		}
	}
	length, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
	if err != nil || length < 0 {
		return nil, 0, "", fmt.Errorf("invalid WARC content length")
	}
	response, err := http.ReadResponse(bufio.NewReader(io.LimitReader(r, length)), &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, 0, "", err
	}
	defer response.Body.Close()
	var bodyReader io.Reader = response.Body
	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(bodyReader)
		if err != nil {
			return nil, 0, "", err
		}
		defer gz.Close()
		bodyReader = gz
	}
	if maxBody > 0 {
		bodyReader = io.LimitReader(bodyReader, maxBody+1)
	}
	body, err := io.ReadAll(bodyReader)
	if err != nil {
		return nil, 0, "", err
	}
	if maxBody > 0 && int64(len(body)) > maxBody {
		return nil, response.StatusCode, response.Header.Get("Content-Type"), fmt.Errorf("WARC HTTP body exceeds configured body size")
	}
	return body, response.StatusCode, response.Header.Get("Content-Type"), nil
}
