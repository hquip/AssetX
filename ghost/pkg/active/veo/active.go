package veo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/internal/veo/fingerprint"
	"github.com/hquip/agent_ai/internal/veo/shared"
	"github.com/hquip/agent_ai/internal/veo/types"
	"github.com/hquip/agent_ai/pkg/netx"
)

// taskHTTPClient keeps one task's context, scope, headers and response cache.
// Each distinct URL/header request is coalesced; actual response headers survive.
type taskHTTPClient struct {
	ctx       context.Context
	client    *http.Client
	cfg       Config
	mu        sync.Mutex
	responses map[string]*types.HTTPResponse
	failures  map[string]error
	inflight  map[string]chan struct{}
	report    *Report
}

func (c *taskHTTPClient) MakeRequest(raw string) (string, int, error) {
	return c.MakeRequestWithHeaders(raw, nil)
}
func (c *taskHTTPClient) MakeRequestWithHeaders(raw string, headers map[string]string) (string, int, error) {
	response, err := c.MakeResponse(raw, headers)
	if err != nil {
		return "", 0, err
	}
	return response.Body, response.StatusCode, nil
}

func (c *taskHTTPClient) MakeResponse(raw string, headers map[string]string) (*types.HTTPResponse, error) {
	if !c.cfg.AllowURL(raw) {
		return nil, fmt.Errorf("fingerprint URL outside scope")
	}
	encoded, _ := json.Marshal(headers)
	key := raw + "|" + string(encoded)
	for {
		if c.ctx.Err() != nil {
			return nil, c.ctx.Err()
		}
		c.mu.Lock()
		if response, ok := c.responses[key]; ok {
			c.mu.Unlock()
			return response, nil
		}
		if err, ok := c.failures[key]; ok {
			c.mu.Unlock()
			return nil, err
		}
		if pending, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-pending:
				continue
			case <-c.ctx.Done():
				return nil, c.ctx.Err()
			}
		}
		pending := make(chan struct{})
		c.inflight[key] = pending
		c.mu.Unlock()
		response, err := c.fetch(raw, headers)
		c.mu.Lock()
		c.report.Attempted++
		if err != nil {
			c.failures[key] = err
			c.report.Errors++
		} else {
			c.responses[key] = response
			c.report.Responded++
		}
		delete(c.inflight, key)
		close(pending)
		c.mu.Unlock()
		return response, err
	}
}

func (c *taskHTTPClient) fetch(raw string, headers map[string]string) (*types.HTTPResponse, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Ghost/1.0 (VEO fingerprint)")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	response, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, c.cfg.MaxBodyBytes))
	if err != nil {
		return nil, err
	}
	return &types.HTTPResponse{URL: raw, Method: http.MethodGet, StatusCode: response.StatusCode, Body: string(body),
		ContentType: response.Header.Get("Content-Type"), ResponseHeaders: response.Header, Server: response.Header.Get("Server"),
		ContentLength: int64(len(body)), Title: shared.ExtractTitle(string(body))}, nil
}

func (a *Analyzer) ActiveRuleCounts() (paths, headers, icons int) {
	return a.engine.GetPathRulesCount(), a.engine.GetHeaderRulesCount(), len(a.engine.GetIconRules())
}

// Probe transplants VEO's path/header/icon/404 probing while retaining Ghost's
// cancellable HTTP stack. All engine caches are private to one origin/task.
func (a *Analyzer) Probe(ctx context.Context, inputs []string, cfg Config) (Report, error) {
	var report Report
	if cfg.AllowURL == nil {
		return report, fmt.Errorf("active fingerprints require URL scope policy")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 20
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 256 * 1024
	}
	transport := &http.Transport{Proxy: netx.ProxyFunc, DialContext: netx.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns: cfg.Concurrency * 2, MaxIdleConnsPerHost: cfg.Concurrency, ResponseHeaderTimeout: cfg.Timeout, TLSHandshakeTimeout: cfg.Timeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	byURL := map[string]int{}
	add := func(result *fingerprint.ProbeResult, origin, kind string) {
		if result == nil || len(result.Matches) == 0 {
			return
		}
		response := result.Response
		copyResponse := *response
		if kind == "icon" || kind == "404" {
			copyResponse.URL = origin
		}
		index, exists := byURL[copyResponse.URL]
		if !exists {
			asset := responseAsset(&copyResponse)
			asset.Source = "veo-active"
			asset.Tags = []string{"veo", "active-fingerprint"}
			asset.Raw["veo_evidence"] = kind
			report.Assets = append(report.Assets, asset)
			index = len(report.Assets) - 1
			byURL[copyResponse.URL] = index
		}
		asset := report.Assets[index]
		asset.Raw["veo_evidence"] = mergeText(asset.Raw["veo_evidence"], kind)
		for _, match := range result.Matches {
			if match != nil {
				asset.Products = mergeProducts(asset.Products, []string{match.Technology})
			}
		}
	}
	for _, origin := range Origins(inputs, cfg.AllowURL) {
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		engine := a.engine.Fork(&fingerprint.EngineConfig{DisableMatchHistory: true, DisableTimeoutDrop: true, MaxConcurrency: cfg.Concurrency})
		adapter := &taskHTTPClient{ctx: ctx, client: client, cfg: cfg, responses: map[string]*types.HTTPResponse{}, failures: map[string]error{}, inflight: map[string]chan struct{}{}, report: &report}
		base := strings.TrimSuffix(origin, "/")
		paths, _ := engine.ExecuteActiveProbing(ctx, base, adapter)
		for _, result := range paths {
			add(result, origin, "path")
		}
		icons, _ := engine.ExecuteIconProbing(ctx, base, adapter)
		add(icons, origin, "icon")
		missing, _ := engine.Execute404Probing(ctx, base, adapter)
		add(missing, origin, "404")
	}
	sort.Slice(report.Assets, func(i, j int) bool { return report.Assets[i].URL < report.Assets[j].URL })
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	if report.Attempted > 0 && report.Responded == 0 {
		return report, fmt.Errorf("all %d fingerprint requests failed", report.Attempted)
	}
	return report, nil
}

func mergeProducts(left, right []string) []string {
	seen := map[string]bool{}
	var products []string
	for _, list := range [][]string{left, right} {
		for _, name := range list {
			if name != "" && !seen[strings.ToLower(name)] {
				seen[strings.ToLower(name)] = true
				products = append(products, name)
			}
		}
	}
	return products
}

func mergeText(left, right string) string {
	return strings.Join(mergeProducts(strings.Split(left, ","), strings.Split(right, ",")), ",")
}
