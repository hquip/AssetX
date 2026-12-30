// Package veo adapts embedded VEO modules to Ghost's collection lifecycle.
package veo

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/internal/veo/dirscan"
	"github.com/hquip/agent_ai/internal/veo/fingerprint"
	"github.com/hquip/agent_ai/internal/veo/resources"
	"github.com/hquip/agent_ai/internal/veo/shared"
	"github.com/hquip/agent_ai/internal/veo/types"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
)

const UpstreamCommit = "f39bb544d92e067e981f3eaa5035b34a9cd91bf1"

type Analyzer struct{ engine *fingerprint.Engine }

func NewAnalyzer(rules []byte) (*Analyzer, error) {
	e := fingerprint.NewEngine(&fingerprint.EngineConfig{DisableMatchHistory: true})
	if err := e.LoadRulesBytes(rules); err != nil {
		return nil, err
	}
	return &Analyzer{engine: e}, nil
}

var initialize sync.Once
var defaultAnalyzer *Analyzer
var initializeErr error

func DefaultAnalyzer() (*Analyzer, error) {
	initialize.Do(func() { defaultAnalyzer, initializeErr = NewAnalyzer(resources.Fingerprints) })
	return defaultAnalyzer, initializeErr
}

func (a *Analyzer) RulesCount() int { return a.engine.GetRulesCount() }

// Analyze only consumes an existing response. It cannot issue HTTP requests.
func (a *Analyzer) Analyze(rawURL string, status int, headers http.Header, body []byte, title string) []string {
	return a.AnalyzeWithIcons(rawURL, status, headers, body, title, nil)
}

func (a *Analyzer) AnalyzeWithIcons(rawURL string, status int, headers http.Header, body []byte, title string, icons map[string]string) []string {
	if a == nil {
		return nil
	}
	response := &types.HTTPResponse{URL: rawURL, Method: http.MethodGet, StatusCode: status,
		ResponseHeaders: headers, Body: string(body), Title: title, ContentLength: int64(len(body)),
		ContentType: headers.Get("Content-Type"), Server: headers.Get("Server"), IconHashes: icons}
	matches := a.engine.AnalyzeResponseWithClientSilent(response, nil)
	seen := map[string]bool{}
	var products []string
	for _, match := range matches {
		if match != nil && match.Technology != "" && !seen[match.Technology] {
			seen[match.Technology] = true
			products = append(products, match.Technology)
		}
	}
	sort.Strings(products)
	return products
}

func Dictionary() []string {
	var entries []string
	for _, line := range strings.Split(resources.Directories, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			entries = append(entries, line)
		}
	}
	return entries
}

type Config struct {
	Concurrency  int
	Timeout      time.Duration
	MaxBodyBytes int64
	Dictionary   []string // nil uses embedded paths; a supplied empty list is an error.
	AllowURL     func(string) bool
	Fingerprint  bool
	Recursive    bool
	MaxDepth     int // 0 = unlimited when Recursive is enabled
}

type Report struct {
	Baselines []BaselineEvidence `json:"baselines,omitempty"`
	Attempted int                `json:"attempted"`
	Responded int                `json:"responded"`
	Errors    int                `json:"errors"`
	Soft404   int                `json:"soft404"`
	Layers    int                `json:"layers"`
	Assets    []*models.Asset    `json:"assets"`
}

// Origins discards credentials, queries and fragments before path generation.
func Origins(inputs []string, allowed func(string) bool) []string {
	seen := map[string]bool{}
	var origins []string
	for _, input := range inputs {
		u, err := url.Parse(input)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		u.User = nil
		u.Path = "/"
		u.RawPath = ""
		u.RawQuery = ""
		u.Fragment = ""
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		origin := u.String()
		if !seen[origin] && (allowed == nil || allowed(origin)) {
			seen[origin] = true
			origins = append(origins, origin)
		}
	}
	sort.Strings(origins)
	return origins
}

// Scan uses the VEO URL generator and page filter, with a private HTTP transport.
// Redirects are recorded as responses rather than followed across project scope.
// A failed individual URL doesn't discard successful directory findings.
func Scan(ctx context.Context, inputs []string, cfg Config) (Report, error) {
	var report Report
	if cfg.AllowURL == nil {
		return report, errors.New("directory discovery requires URL scope policy")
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
	if cfg.Dictionary == nil {
		cfg.Dictionary = Dictionary()
	}
	if len(cfg.Dictionary) == 0 {
		return report, errors.New("directory dictionary is empty")
	}
	var analyzer *Analyzer
	var err error
	if cfg.Fingerprint {
		analyzer, err = DefaultAnalyzer()
		if err != nil {
			return report, err
		}
	}
	transport := &http.Transport{Proxy: netx.ProxyFunc, DialContext: netx.DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // public recon also records invalid-cert services
		MaxIdleConns:    cfg.Concurrency * 2, MaxIdleConnsPerHost: cfg.Concurrency,
		ResponseHeaderTimeout: cfg.Timeout, TLSHandshakeTimeout: cfg.Timeout, IdleConnTimeout: 30 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(target string) (*types.HTTPResponse, error) {
		if !cfg.AllowURL(target) {
			return nil, errors.New("URL outside directory scope")
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if e != nil {
			return nil, e
		}
		req.Header.Set("User-Agent", "Ghost/1.0 (VEO discovery)")
		resp, e := client.Do(req)
		if e != nil {
			return nil, e
		}
		defer resp.Body.Close()
		body, e := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBodyBytes))
		if e != nil {
			return nil, e
		}
		return &types.HTTPResponse{URL: target, Method: http.MethodGet, StatusCode: resp.StatusCode,
			Title: shared.ExtractTitle(string(body)), Body: string(body), ContentLength: int64(len(body)),
			ContentType: resp.Header.Get("Content-Type"), Server: resp.Header.Get("Server"), ResponseHeaders: resp.Header}, nil
	}
	for _, origin := range Origins(inputs, cfg.AllowURL) {
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		scanned := map[string]bool{}
		layerScanner := func(bases []string, _ *dirscan.ResponseFilter, depth int) ([]types.HTTPResponse, error) {
			generator := dirscan.NewURLGenerator()
			generator.SetDictionary(cfg.Dictionary)
			var targets []string
			if depth == 0 {
				targets = generator.GenerateURLs(bases)
			} else {
				targets = generator.GenerateRecursiveURLs(bases)
			}
			unique := targets[:0]
			for _, target := range targets {
				if !scanned[target] && cfg.AllowURL(target) {
					scanned[target] = true
					unique = append(unique, target)
				}
			}
			targets = unique
			report.Layers++
			// Probe two random missing paths. Only identical normalized responses
			// establish a soft-404 signature, avoiding length/title-only false matches.
			random := make([]byte, 12)
			if _, err = rand.Read(random); err != nil {
				return nil, err
			}
			missing := "__ghost_missing_" + hex.EncodeToString(random)
			baselines := map[string]*missingPageBaseline{}
			for _, base := range bases {
				var samples []*types.HTTPResponse
				for _, suffix := range []string{"_a", "_b", "_c"} {
					response, _ := fetch(base + missing + suffix)
					samples = append(samples, response)
				}
				if baseline := learnMissingPage(base, samples); baseline != nil {
					baselines[base] = baseline
					report.Baselines = append(report.Baselines, baseline.evidence)
				}
			}
			filterConfig := dirscan.DefaultFilterConfig()
			filterConfig.ValidStatusCodes = []int{200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405, 500}
			// Similar lengths and common titles can belong to distinct real pages.
			// Use explicit missing-page signatures instead of lossy global hash limits.
			filterConfig.DisableHashFilter = true
			filter := dirscan.NewResponseFilter(filterConfig)
			var mu sync.Mutex
			var pages []types.HTTPResponse
			jobs := make(chan string)
			var workers sync.WaitGroup
			for i := 0; i < min(cfg.Concurrency, len(targets)); i++ {
				workers.Add(1)
				go func() {
					defer workers.Done()
					for target := range jobs {
						if ctx.Err() != nil {
							return
						}
						response, e := fetch(target)
						mu.Lock()
						report.Attempted++
						if e != nil {
							report.Errors++
							mu.Unlock()
							continue
						}
						report.Responded++
						soft404 := false
						for base, baseline := range baselines {
							if strings.HasPrefix(target, base) && baseline.matches(response) {
								soft404 = true
								break
							}
						}
						if soft404 {
							report.Soft404++
							mu.Unlock()
							continue
						}
						mu.Unlock()
						valid := filter.FilterResponses([]*types.HTTPResponse{response})
						if valid == nil || len(valid.ValidPages) == 0 {
							continue
						}
						asset := responseAsset(response)
						if analyzer != nil {
							asset.Products = analyzer.Analyze(response.URL, response.StatusCode, http.Header(response.ResponseHeaders), []byte(response.Body), response.Title)
						}
						mu.Lock()
						report.Assets = append(report.Assets, asset)
						// Recursive helpers need metadata only; release response payloads.
						response.Body = ""
						response.ResponseBody = ""
						response.ResponseHeaders = nil
						pages = append(pages, *response)
						mu.Unlock()
					}
				}()
			}
		feed:
			for _, target := range targets {
				select {
				case jobs <- target:
				case <-ctx.Done():
					break feed
				}
			}
			close(jobs)
			workers.Wait()
			return pages, ctx.Err()
		}
		depth := -1
		if cfg.Recursive {
			depth = cfg.MaxDepth
		}
		if _, err = dirscan.RunRecursiveScan(ctx, []string{origin}, depth, layerScanner, nil); err != nil {
			return report, err
		}
	}
	sort.Slice(report.Assets, func(i, j int) bool { return report.Assets[i].URL < report.Assets[j].URL })
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	if report.Attempted > 0 && report.Responded == 0 {
		return report, fmt.Errorf("all %d directory requests failed", report.Attempted)
	}
	return report, nil
}

func pageSignature(response *types.HTTPResponse) [32]byte {
	u, _ := url.Parse(response.URL)
	body := response.Body
	if u != nil && u.Path != "/" {
		body = strings.ReplaceAll(body, u.Path, "__PATH__")
		body = strings.ReplaceAll(body, strings.TrimPrefix(u.Path, "/"), "__PATH__")
	}
	return sha256.Sum256([]byte(strconv.Itoa(response.StatusCode) + "|" + response.ContentType + "|" + body))
}

func responseAsset(response *types.HTTPResponse) *models.Asset {
	u, _ := url.Parse(response.URL)
	asset := models.NewAsset()
	asset.URL = response.URL
	asset.Host = u.Hostname()
	asset.Domain = u.Hostname()
	asset.Protocol = u.Scheme
	if net.ParseIP(u.Hostname()) != nil {
		asset.IP = u.Hostname()
	}
	if u.Scheme == "https" {
		asset.Port = 443
	} else {
		asset.Port = 80
	}
	if u.Port() != "" {
		asset.Port, _ = strconv.Atoi(u.Port())
	}
	asset.Title = response.Title
	asset.Server = response.Server
	asset.Source = "veo-dir"
	asset.Tags = []string{"directory-discovery", "veo"}
	asset.UpdateTime = time.Now().UTC().Format(time.RFC3339)
	asset.Raw = map[string]string{"dedup_key": "url", "status": strconv.Itoa(response.StatusCode),
		"content_type": response.ContentType, "content_length": strconv.FormatInt(response.ContentLength, 10), "collector_module": "veo"}
	// Do not persist bodies, snippets, cookies, authorization or query secrets.
	return asset
}
