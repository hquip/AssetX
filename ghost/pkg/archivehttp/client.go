// Package archivehttp shares passive archive request caches and provider backoff.
package archivehttp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/netx"
)

type Response struct {
	Status      int       `json:"status"`
	Body        []byte    `json:"body"`
	ContentType string    `json:"content_type"`
	SavedAt     time.Time `json:"saved_at"`
}
type StatusError struct {
	Status  int
	RetryAt time.Time
}

func (e *StatusError) Error() string {
	if !e.RetryAt.IsZero() {
		return fmt.Sprintf("archive HTTP status %d; retry after %s", e.Status, e.RetryAt.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf("archive HTTP status %d", e.Status)
}

type Client struct {
	HTTP     *http.Client
	CacheDir string
	TTL      time.Duration
	Retries  int
	Interval time.Duration
	// Snapshot workers wait through provider cooldowns instead of turning the
	// remaining snapshot queue into immediate rate-limit failures. Index/API
	// callers retain the default fail-fast behavior for quota reporting.
	WaitForCooldown bool
}
type gate struct {
	mu       sync.Mutex
	next     time.Time
	cooldown time.Time
}

var gates sync.Map
var lockOnce sync.Once
var requestLocks [256]chan struct{}

func (g *gate) acquire(ctx context.Context, interval time.Duration, waitCooldown bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		g.mu.Lock()
		now := time.Now()
		if g.cooldown.After(now) && !waitCooldown {
			at := g.cooldown
			g.mu.Unlock()
			return &StatusError{Status: http.StatusTooManyRequests, RetryAt: at}
		}
		ready := g.next
		if g.cooldown.After(ready) {
			ready = g.cooldown
		}
		if !ready.After(now) {
			g.next = now.Add(interval)
			g.mu.Unlock()
			return nil
		}
		g.mu.Unlock()
		if err := wait(ctx, time.Until(ready)); err != nil {
			return err
		}
		// Recheck after waiting: another request may have extended cooldown.
	}
}

func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: netx.ProxyFunc, DialContext: netx.DialContext, MaxIdleConns: 64, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			for _, k := range []string{"Authorization", "Cookie", "API-Key", "X-OTX-API-KEY"} {
				req.Header.Del(k)
			}
		}
		return nil
	}}, CacheDir: "data/passive_history/pages", TTL: 24 * time.Hour, Retries: 3, Interval: time.Second}
}
func (c *Client) Configure(cfg map[string]any) {
	if n, ok := cfg["timeout"].(int); ok && n >= 0 {
		c.HTTP.Timeout = time.Duration(n) * time.Second
	}
	if n, ok := cfg["request_retries"].(int); ok && n >= 0 {
		c.Retries = n
	}
	if p, ok := cfg["history_cache_dir"].(string); ok {
		c.CacheDir = p
	}
	if n, ok := cfg["history_cache_ttl"].(int); ok && n >= 0 {
		c.TTL = time.Duration(n) * time.Second
	}
	if raw, ok := cfg["proxy"].(string); ok && raw != "" {
		if p, err := url.Parse(raw); err == nil {
			c.HTTP.Transport.(*http.Transport).Proxy = http.ProxyURL(p)
		}
	}
}
func cacheKey(raw string, headers http.Header) string {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	value := raw
	for _, k := range keys {
		value += "\x00" + k + ":" + strings.Join(headers.Values(k), "\x00")
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}
func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func retryDelay(header http.Header, attempt int) time.Duration {
	if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(header.Get("Retry-After")); err == nil {
		return max(time.Until(at), time.Duration(0))
	}
	if seconds, err := strconv.Atoi(header.Get("X-Rate-Limit-Reset-After")); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	return time.Second * time.Duration(1<<min(attempt, 6))
}
func (c *Client) Get(ctx context.Context, raw string, headers http.Header, validate func(*Response) error) (*Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.pruneExpired()
	key := cacheKey(raw, headers)
	lockOnce.Do(func() {
		for i := range requestLocks {
			requestLocks[i] = make(chan struct{}, 1)
		}
	})
	bucket, _ := strconv.ParseUint(key[:2], 16, 8)
	lock := requestLocks[bucket]
	select {
	case lock <- struct{}{}:
		defer func() { <-lock }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	file := filepath.Join(c.CacheDir, key+".json")
	if c.CacheDir != "" && c.TTL > 0 {
		if data, err := os.ReadFile(file); err == nil {
			var cached Response
			if json.Unmarshal(data, &cached) == nil && (cached.Status == 200 || cached.Status == 206) && time.Since(cached.SavedAt) < c.TTL && (validate == nil || validate(&cached) == nil) {
				return &cached, nil
			}
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	gateKey := strings.ToLower(parsed.Host)
	if key := headers.Get("API-Key"); key != "" {
		gateKey += fmt.Sprintf("/%x", sha256.Sum256([]byte(key)))
	}
	if strings.Contains(parsed.Path, "/api/v1/") {
		parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
		if len(parts) > 2 {
			gateKey += "/" + parts[2]
		}
	}
	v, _ := gates.LoadOrStore(gateKey, &gate{})
	g := v.(*gate)
	for attempt := 0; attempt <= c.Retries; attempt++ {
		if err := g.acquire(ctx, c.Interval, c.WaitForCooldown); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		if headers != nil {
			req.Header = headers.Clone()
		}
		req.Header.Set("User-Agent", "Ghost-History/1.0")
		req.Header.Set("Accept", "application/json,text/plain,*/*")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			var network net.Error
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt < c.Retries && (errors.As(err, &network) && network.Timeout() || strings.Contains(err.Error(), "connection reset") || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) {
				if err := wait(ctx, time.Second*time.Duration(1<<attempt)); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		var reader io.Reader = resp.Body
		var rangeLength int64
		if value := req.Header.Get("Range"); value != "" {
			parts := strings.Split(strings.TrimPrefix(value, "bytes="), "-")
			if len(parts) != 2 {
				resp.Body.Close()
				return nil, fmt.Errorf("invalid archive range")
			}
			start, startErr := strconv.ParseInt(parts[0], 10, 64)
			end, endErr := strconv.ParseInt(parts[1], 10, 64)
			if startErr != nil || endErr != nil || start < 0 || end < start {
				resp.Body.Close()
				return nil, fmt.Errorf("invalid archive range")
			}
			if resp.StatusCode == 200 {
				resp.Body.Close()
				return nil, fmt.Errorf("archive server ignored requested byte range")
			}
			if resp.StatusCode == 206 {
				rangeLength = end - start + 1
				reader = io.LimitReader(resp.Body, rangeLength+1)
			}
		}
		body, readErr := io.ReadAll(reader)
		resp.Body.Close()
		if rangeLength > 0 && int64(len(body)) != rangeLength {
			return nil, fmt.Errorf("archive byte range length mismatch")
		}
		result := &Response{Status: resp.StatusCode, Body: body, ContentType: resp.Header.Get("Content-Type"), SavedAt: time.Now()}
		if resp.StatusCode == 429 {
			at := time.Now().Add(max(retryDelay(resp.Header, attempt), time.Minute))
			g.mu.Lock()
			g.cooldown = at
			g.mu.Unlock()
			if c.WaitForCooldown && attempt < c.Retries {
				continue
			}
			return result, &StatusError{Status: 429, RetryAt: at}
		}
		if resp.Header.Get("X-Rate-Limit-Remaining") == "0" {
			at := time.Now().Add(retryDelay(resp.Header, attempt))
			g.mu.Lock()
			g.cooldown = at
			g.mu.Unlock()
		}
		if readErr != nil || resp.StatusCode >= 500 {
			if attempt < c.Retries {
				if err := wait(ctx, retryDelay(resp.Header, attempt)); err != nil {
					return nil, err
				}
				continue
			}
			if readErr != nil {
				return result, readErr
			}
			return result, &StatusError{Status: resp.StatusCode}
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			return result, &StatusError{Status: resp.StatusCode}
		}
		if validate != nil {
			if err := validate(result); err != nil {
				return result, err
			}
		}
		if c.CacheDir != "" && c.TTL > 0 {
			if os.MkdirAll(c.CacheDir, 0700) == nil {
				data, _ := json.Marshal(result)
				if tmp, err := os.CreateTemp(c.CacheDir, "page-*.tmp"); err == nil {
					name := tmp.Name()
					tmp.Chmod(0600)
					_, writeErr := tmp.Write(data)
					tmp.Close()
					if writeErr == nil {
						os.Rename(name, file)
					}
					os.Remove(name)
				}
			}
		}
		return result, nil
	}
	return nil, fmt.Errorf("archive request retries exhausted")
}
