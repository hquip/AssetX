// Active probing HTTP endpoints: subbrute / httpx / portscan.
//
// All probes are exposed under /api/active/*. Port scanning additionally has
// an asynchronous task mode with progress, cancellation and paged results.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/active/asn"
	"github.com/hquip/agent_ai/pkg/active/cdninfo"
	"github.com/hquip/agent_ai/pkg/active/dnsadv"
	"github.com/hquip/agent_ai/pkg/active/dnsrecord"
	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/active/katana"
	"github.com/hquip/agent_ai/pkg/active/portscan"
	"github.com/hquip/agent_ai/pkg/active/sensifile"
	"github.com/hquip/agent_ai/pkg/active/subdomain"
	"github.com/hquip/agent_ai/pkg/active/tlscert"
	"github.com/hquip/agent_ai/pkg/active/webmeta"
	"github.com/hquip/agent_ai/pkg/active/whoisrdap"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/runner"
)

// ---- safety caps shared by all three handlers ----
const (
	activeMaxTargets     = 500
	activeMaxConcurrency = 1000
	activeMaxRuntimeSec  = 3600 // 60 min hard cap per async request (needed for full 65,535-port scans)
	activeDefaultRuntime = 120 * time.Second
)

// activeReqCtx wraps the http request context with the per-request hard cap.
// Caller MUST call cancel() to release resources.
func activeReqCtx(r *http.Request, requestedTimeoutSec int) (context.Context, context.CancelFunc) {
	if requestedTimeoutSec <= 0 || requestedTimeoutSec > activeMaxRuntimeSec {
		return context.WithTimeout(r.Context(), activeDefaultRuntime)
	}
	return context.WithTimeout(r.Context(), time.Duration(requestedTimeoutSec)*time.Second)
}

// activeNetworkCtx applies the same task-scoped network policy used by the
// passive runner and the automatic active chain. An explicit request proxy is
// allowed for callers such as jscrawl; an empty override keeps the configured
// runner proxy unchanged.
func (s *server) activeNetworkCtx(r *http.Request, requestedTimeoutSec int, proxyOverride string) (context.Context, context.CancelFunc) {
	ctx, cancel := activeReqCtx(r, requestedTimeoutSec)
	return s.withActiveNetworkPolicy(ctx, proxyOverride), cancel
}

func (s *server) withActiveNetworkPolicy(ctx context.Context, proxyOverride string) context.Context {
	appCfg := s.configSnapshot()
	proxy := strings.TrimSpace(appCfg.Runner.Proxy)
	if override := strings.TrimSpace(proxyOverride); override != "" {
		proxy = override
	}
	policy := &runner.Config{NoProxy: appCfg.Runner.NoProxy}
	runner.NormalizeNetworkPolicy(policy)
	return netx.WithConfig(ctx, netx.Config{
		Proxy:      proxy,
		NoProxy:    policy.NoProxy,
		DNSServers: appCfg.Runner.DNSServers,
	})
}

// ---- /api/active/subbrute ----

type subbruteReq struct {
	Domain         string   `json:"domain"`
	Domains        []string `json:"domains"`
	WordlistPath   string   `json:"wordlist_path"` // "builtin:top5000" | "builtin:top20000" | absolute path
	Resolvers      []string `json:"resolvers"`
	Concurrency    int      `json:"concurrency"`
	TimeoutSec     int      `json:"timeout_sec"`
	SkipWildcard   bool     `json:"skip_wildcard"`
	WildcardProbes int      `json:"wildcard_probes"`
	IncludeRoot    bool     `json:"include_root"`
	HardTimeoutSec int      `json:"hard_timeout_sec"` // request-level cap
}

func (s *server) handleActiveSubbrute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req subbruteReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	domains := mergeDomains(req.Domain, req.Domains)
	if len(domains) == 0 {
		writeError(w, 400, "domain / domains required")
		return
	}
	if len(domains) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many domains (%d > %d)", len(domains), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}

	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := subdomain.Config{
		WordlistPath:      req.WordlistPath,
		Resolvers:         req.Resolvers,
		UseSystemResolver: len(req.Resolvers) == 0,
		Concurrency:       req.Concurrency,
		Timeout:           time.Duration(maxInt(req.TimeoutSec, 1)) * time.Second,
		SkipWildcard:      req.SkipWildcard,
		WildcardProbes:    req.WildcardProbes,
		IncludeRoot:       req.IncludeRoot,
	}
	brute := subdomain.New(cfg)

	t0 := time.Now()
	all := make([]*subdomain.Result, 0, 64)
	var domainErrors []map[string]string
	for _, d := range domains {
		if ctx.Err() != nil {
			break
		}
		res, err := brute.Run(ctx, d, nil)
		all = append(all, res...)
		if err != nil {
			domainErrors = append(domainErrors, map[string]string{"domain": d, "error": err.Error()})
		}
	}

	writeJSON(w, 200, map[string]any{
		"results":     all,
		"count":       len(all),
		"duration_ms": time.Since(t0).Milliseconds(),
		"domains":     domains,
		"errors":      domainErrors,
		"partial":     len(domainErrors) > 0 || ctx.Err() != nil,
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/httpx ----

type httpxReq struct {
	VEOFingerprint  *bool    `json:"veo_fingerprint,omitempty"`
	Targets         []string `json:"targets"`
	TargetsCSV      string   `json:"targets_csv"` // alternative single-string CSV input
	Concurrency     int      `json:"concurrency"`
	TimeoutSec      int      `json:"timeout_sec"`
	FetchFavicon    bool     `json:"fetch_favicon"`
	FollowRedirects bool     `json:"follow_redirects"`
	SchemesAuto     bool     `json:"schemes_auto"` // when true, probe both http+https for bare hosts
	HardTimeoutSec  int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveHTTPX(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req httpxReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	targets := mergeTargets(req.Targets, req.TargetsCSV)
	if len(targets) == 0 {
		writeError(w, 400, "targets required")
		return
	}
	if len(targets) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many targets (%d > %d)", len(targets), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}

	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := httpx.Config{
		VEOFingerprint:  req.VEOFingerprint,
		Concurrency:     req.Concurrency,
		Timeout:         time.Duration(maxInt(req.TimeoutSec, 1)) * time.Second,
		FetchFavicon:    req.FetchFavicon,
		FollowRedirects: req.FollowRedirects,
		SchemesAuto:     req.SchemesAuto,
	}
	prober := httpx.New(cfg)

	t0 := time.Now()
	results := prober.Run(ctx, targets, nil)
	writeJSON(w, 200, map[string]any{
		"results":     results,
		"count":       len(results),
		"duration_ms": time.Since(t0).Milliseconds(),
		"targets":     targets,
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/portscan ----

type portscanReq struct {
	Targets             []string `json:"targets"`
	TargetsCSV          string   `json:"targets_csv"`
	Preset              string   `json:"preset"`     // top100|top1000|web|services|all
	PortRange           string   `json:"port_range"` // "80,443,8000-8100"
	Ports               []int    `json:"ports"`
	Protocol            string   `json:"protocol"` // tcp|udp|both
	Protocols           []string `json:"protocols"`
	ExcludePorts        []int    `json:"exclude_ports"`
	ExcludePortRange    string   `json:"exclude_port_range"`
	ExcludeIPs          []string `json:"exclude_ips"`
	MaxIPs              int      `json:"max_ips"`
	Concurrency         int      `json:"concurrency"`
	AdaptiveConcurrency bool     `json:"adaptive_concurrency"`
	MinConcurrency      int      `json:"min_concurrency"`
	MaxConcurrency      int      `json:"max_concurrency"`
	PerHostConcurrency  int      `json:"per_host_concurrency"`
	TimeoutMs           int      `json:"timeout_ms"`
	RetryTimeoutMs      int      `json:"retry_timeout_ms"`
	RetryPerPort        *int     `json:"retry_per_port"`
	GrabBanner          bool     `json:"grab_banner"`
	BannerTimeoutMs     int      `json:"banner_timeout_ms"`
	ServiceDetection    bool     `json:"service_detection"`
	OSFingerprint       bool     `json:"os_fingerprint"`
	IncludeNonOpen      bool     `json:"include_non_open"`
	UDPReadMaxBytes     int      `json:"udp_read_max_bytes"`
	SkipResolve         bool     `json:"skip_resolve"`
	ScanType            string   `json:"scan_type"`
	SynRate             int      `json:"syn_rate"`
	HardTimeoutSec      int      `json:"hard_timeout_sec"`
	Async               bool     `json:"async"`
}

type portscanJob struct {
	mu             sync.RWMutex
	ID             string
	Status         string
	Error          string
	Targets        []string
	IncludeNonOpen bool
	StartedAt      time.Time
	FinishedAt     time.Time
	Progress       portscan.ProgressEvent
	Results        []*portscan.Result
	Report         *portscan.ScanReport
	cancel         context.CancelFunc
}

const standalonePortscanStageKey = "standalone:portscan"

// standalonePortscanRequest marks a SQLite checkpoint as an independent
// /api/active/portscan task. The existing /api/run checkpoint format remains
// unchanged and can therefore keep using the same table.
type standalonePortscanRequest struct {
	Kind    string      `json:"kind"`
	Request portscanReq `json:"request"`
}

type standalonePortscanCheckpoint struct {
	Progress  portscan.ProgressEvent `json:"progress"`
	Results   []*portscan.Result     `json:"results"`
	StartedAt time.Time              `json:"started_at"`
}

func (j *portscanJob) update(ev portscan.ProgressEvent) {
	j.mu.Lock()
	j.Progress = ev
	if ev.Result != nil && (j.IncludeNonOpen || ev.Result.State == portscan.StateOpen) {
		j.Results = append(j.Results, ev.Result)
	}
	j.mu.Unlock()
}

func (j *portscanJob) finish(report *portscan.ScanReport, status, errMsg string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.FinishedAt = time.Now().UTC()
	j.Report = report
	j.Status = status
	j.Error = errMsg
}

func filterPortscanResults(results []*portscan.Result, includeNonOpen bool) []*portscan.Result {
	out := make([]*portscan.Result, 0, len(results))
	for _, result := range results {
		if result == nil || (!includeNonOpen && result.State != portscan.StateOpen) {
			continue
		}
		out = append(out, result)
	}
	return out
}

func portscanResultResumeKey(result *portscan.Result) string {
	if result == nil {
		return ""
	}
	if result.State != portscan.StateOpen && result.State != portscan.StateClosed {
		return ""
	}
	ip := strings.Trim(strings.TrimSpace(result.IP), "[]")
	return strings.ToLower(fmt.Sprintf("%s|%s|%d", result.Transport, ip, result.Port))
}

func (j *portscanJob) checkpoint() standalonePortscanCheckpoint {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return standalonePortscanCheckpoint{
		Progress:  j.Progress,
		Results:   j.Results, // Published entries are immutable; updates only append.
		StartedAt: j.StartedAt,
	}
}

func persistPortscanCheckpoint(jobID string, snapshot standalonePortscanCheckpoint, status, errMsg string) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		log.Printf("[portscan checkpoint] marshal %s: %v", jobID, err)
		return
	}
	state := core.CheckpointSourceState{
		Status: "running", Count: len(snapshot.Results),
		Completed: snapshot.Progress.Stats.Completed,
		Total:     snapshot.Progress.Total, Progress: raw,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if status != "running" {
		state.Status = status
		state.Error = errMsg
		state.Retryable = status == "error" || status == "canceled"
		state.Reason = "standalone portscan checkpoint"
	}
	if err := core.UpdateTaskCheckpointStage(jobID, standalonePortscanStageKey, state, nil); err != nil {
		log.Printf("[portscan checkpoint] update %s: %v", jobID, err)
		return
	}
	if status != "running" {
		if err := core.FinishTaskCheckpoint(jobID, status); err != nil {
			log.Printf("[portscan checkpoint] finish %s: %v", jobID, err)
		}
	}
}

func (s *server) runPortscanJob(job *portscanJob, scanner *portscan.Scanner, targets []string, ctx context.Context, cancel context.CancelFunc) {
	defer cancel()
	var persist func(standalonePortscanCheckpoint, string, string)
	if s.dbReady {
		persist = func(snapshot standalonePortscanCheckpoint, status, errMsg string) {
			persistPortscanCheckpoint(job.ID, snapshot, status, errMsg)
		}
	}
	job.run(ctx, scanner, targets, persist)
}

// portscanRunGate serializes async portscan executions (including checkpoint-resumed
// jobs after a server restart) so concurrent full-port scans cannot saturate the
// host's outbound egress and drop each other's SYN/TCP verification probes.
var portscanRunGate = make(chan struct{}, 1)

func (job *portscanJob) run(ctx context.Context, scanner *portscan.Scanner, targets []string, persist func(standalonePortscanCheckpoint, string, string)) {
	select {
	case portscanRunGate <- struct{}{}:
		defer func() { <-portscanRunGate }()
	case <-ctx.Done():
		if persist != nil {
			persist(job.checkpoint(), "canceled", "")
		}
		job.finish(nil, "canceled", "")
		return
	}
	var checkpoint, flushed chan struct{}
	if persist != nil {
		checkpoint = make(chan struct{}, 1)
		flushed = make(chan struct{})
		go func() {
			defer close(flushed)
			for range checkpoint {
				persist(job.checkpoint(), "running", "")
			}
		}()
	}
	lastScheduled := time.Now()
	report, runErr := scanner.RunReport(ctx, targets, func(ev portscan.ProgressEvent) {
		job.update(ev)
		if checkpoint != nil && ev.Done != ev.Total && (ev.Done%64 == 0 || time.Since(lastScheduled) >= 2*time.Second) {
			select {
			case checkpoint <- struct{}{}:
			default:
			}
			lastScheduled = time.Now()
		}
	})
	status := "done"
	errMsg := ""
	if runErr != nil {
		status, errMsg = "error", runErr.Error()
	} else if report != nil && report.Canceled {
		status = "canceled"
	}
	if checkpoint != nil {
		close(checkpoint)
		<-flushed
		persist(job.checkpoint(), status, errMsg)
	}
	job.finish(report, status, errMsg)
}

func (s *server) startRecoveredPortscan(cp core.TaskCheckpoint) error {
	var envelope standalonePortscanRequest
	if err := json.Unmarshal([]byte(cp.Request), &envelope); err != nil || envelope.Kind != "active-portscan" {
		return fmt.Errorf("invalid standalone portscan checkpoint request")
	}
	targets, cfg, err := s.validatePortscanRequest(&envelope.Request)
	if err != nil {
		return err
	}
	var saved standalonePortscanCheckpoint
	if state, ok := cp.StageStates[standalonePortscanStageKey]; ok && len(state.Progress) > 0 {
		if err := json.Unmarshal(state.Progress, &saved); err != nil {
			return fmt.Errorf("decode portscan checkpoint: %w", err)
		}
	}
	resumeResults := make([]*portscan.Result, 0, len(saved.Results))
	resumeKeys := make([]string, 0, len(saved.Results))
	for _, result := range saved.Results {
		if key := portscanResultResumeKey(result); key != "" {
			resumeKeys = append(resumeKeys, key)
			resumeResults = append(resumeResults, result)
		}
	}
	cfg.ResumeKeys = resumeKeys
	cfg.ResumeResults = resumeResults
	jobCtx, cancel := s.asyncPortscanContext(envelope.Request.HardTimeoutSec)
	startedAt := saved.StartedAt
	if startedAt.IsZero() {
		startedAt = cp.CreatedAt
	}
	job := &portscanJob{
		ID: cp.ID, Status: "running", Targets: targets,
		IncludeNonOpen: envelope.Request.IncludeNonOpen,
		StartedAt:      startedAt, Progress: saved.Progress,
		Results: filterPortscanResults(resumeResults, envelope.Request.IncludeNonOpen),
		cancel:  cancel,
	}
	s.portscanMu.Lock()
	if s.portscanJobs == nil {
		s.portscanJobs = make(map[string]*portscanJob)
	}
	s.portscanJobs[job.ID] = job
	s.portscanMu.Unlock()
	go s.runPortscanJob(job, portscan.New(cfg), targets, jobCtx, cancel)
	return nil
}

func (s *server) validatePortscanRequest(req *portscanReq) ([]string, portscan.Config, error) {
	targets := mergeTargets(req.Targets, req.TargetsCSV)
	if len(targets) == 0 {
		return nil, portscan.Config{}, fmt.Errorf("targets required")
	}
	if len(targets) > activeMaxTargets {
		return nil, portscan.Config{}, fmt.Errorf("too many targets (%d > %d)", len(targets), activeMaxTargets)
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	if req.MaxConcurrency > activeMaxConcurrency {
		req.MaxConcurrency = activeMaxConcurrency
	}
	if req.MaxIPs > 65536 {
		req.MaxIPs = 65536
	}
	if req.PerHostConcurrency > 200 {
		req.PerHostConcurrency = 200
	}
	validProtocol := func(value string) bool {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "", "tcp", "udp", "both", "all":
			return true
		default:
			return false
		}
	}
	if !validProtocol(req.Protocol) {
		return nil, portscan.Config{}, fmt.Errorf("invalid protocol %q", req.Protocol)
	}
	for _, protocol := range req.Protocols {
		if !validProtocol(protocol) {
			return nil, portscan.Config{}, fmt.Errorf("invalid protocol %q", protocol)
		}
	}
	if req.PortRange == "" && len(req.Ports) == 0 {
		switch strings.ToLower(strings.TrimSpace(req.Preset)) {
		case "", "top100", "top1000", "web", "web100", "services", "service", "all":
		default:
			return nil, portscan.Config{}, fmt.Errorf("invalid preset %q", req.Preset)
		}
	}
	for _, port := range append(append([]int(nil), req.Ports...), req.ExcludePorts...) {
		if port < 1 || port > 65535 {
			return nil, portscan.Config{}, fmt.Errorf("invalid port %d", port)
		}
	}
	for _, excluded := range req.ExcludeIPs {
		if strings.Contains(excluded, "/") {
			if _, _, err := net.ParseCIDR(strings.TrimSpace(excluded)); err != nil {
				return nil, portscan.Config{}, fmt.Errorf("invalid exclude IP/CIDR %q", excluded)
			}
		}
	}
	if req.PortRange != "" {
		if _, err := portscan.ParseRange(req.PortRange); err != nil {
			return nil, portscan.Config{}, fmt.Errorf("invalid port_range: %w", err)
		}
	}
	if req.ExcludePortRange != "" {
		if _, err := portscan.ParseRange(req.ExcludePortRange); err != nil {
			return nil, portscan.Config{}, fmt.Errorf("invalid exclude_port_range: %w", err)
		}
	}
	probeTimeout := func(ms int) time.Duration {
		if ms <= 0 {
			return 0
		}
		return time.Duration(maxInt(ms, 100)) * time.Millisecond
	}
	retryPerPort := portscan.DefaultRetryPerPort
	if req.RetryPerPort != nil {
		retryPerPort = *req.RetryPerPort
	}
	cfg := portscan.Config{
		Protocol:            req.Protocol,
		Protocols:           req.Protocols,
		Ports:               req.Ports,
		PortPreset:          req.Preset,
		PortRange:           req.PortRange,
		ExcludePorts:        req.ExcludePorts,
		ExcludePortRange:    req.ExcludePortRange,
		ExcludeIPs:          req.ExcludeIPs,
		MaxIPs:              req.MaxIPs,
		Concurrency:         req.Concurrency,
		AdaptiveConcurrency: req.AdaptiveConcurrency,
		MinConcurrency:      req.MinConcurrency,
		MaxConcurrency:      req.MaxConcurrency,
		PerHostConcurrency:  req.PerHostConcurrency,
		Timeout:             probeTimeout(req.TimeoutMs),
		RetryTimeout:        probeTimeout(req.RetryTimeoutMs),
		RetryPerPort:        retryPerPort,
		GrabBanner:          req.GrabBanner,
		BannerTimeout:       time.Duration(maxInt(req.BannerTimeoutMs, 100)) * time.Millisecond,
		ServiceDetection:    req.ServiceDetection,
		OSFingerprint:       req.OSFingerprint,
		IncludeNonOpen:      req.IncludeNonOpen,
		UDPReadMaxBytes:     req.UDPReadMaxBytes,
		SkipResolve:         req.SkipResolve,
		ScanType:            req.ScanType,
		SynRate:             req.SynRate,
	}
	return targets, cfg, nil
}

func (s *server) asyncPortscanContext(requestedTimeoutSec int) (context.Context, context.CancelFunc) {
	timeout := time.Hour
	if requestedTimeoutSec > 0 {
		seconds := min(int64(requestedTimeoutSec), math.MaxInt64/int64(time.Second))
		timeout = time.Duration(seconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	return s.withActiveNetworkPolicy(ctx, ""), cancel
}

func (s *server) handleActivePortscan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req portscanReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	targets, cfg, err := s.validatePortscanRequest(&req)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	scanner := portscan.New(cfg)
	if req.Async {
		ctx, cancel := s.asyncPortscanContext(req.HardTimeoutSec)
		job := &portscanJob{ID: randomID(), Status: "running", Targets: targets, IncludeNonOpen: req.IncludeNonOpen, StartedAt: time.Now().UTC(), cancel: cancel}
		s.portscanMu.Lock()
		if s.portscanJobs == nil {
			s.portscanJobs = make(map[string]*portscanJob)
		}
		if len(s.portscanJobs) >= 100 {
			for id, old := range s.portscanJobs {
				old.mu.RLock()
				done := old.Status != "running"
				old.mu.RUnlock()
				if done {
					delete(s.portscanJobs, id)
					break
				}
			}
		}
		s.portscanJobs[job.ID] = job
		s.portscanMu.Unlock()
		if s.dbReady {
			checkpoint := standalonePortscanRequest{Kind: "active-portscan", Request: req}
			if err := core.SaveTaskCheckpoint(job.ID, checkpoint); err != nil {
				log.Printf("[portscan checkpoint] create %s: %v", job.ID, err)
			}
		}
		go s.runPortscanJob(job, scanner, targets, ctx, cancel)
		writeJSON(w, http.StatusAccepted, map[string]any{"scan_id": job.ID, "status": "running", "targets": targets})
		return
	}

	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	report, err := scanner.RunReport(ctx, targets, nil)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, portscanResponse(report, targets, req.IncludeNonOpen))
}

func portscanResponse(report *portscan.ScanReport, targets []string, includeNonOpen bool) map[string]any {
	results := make([]*portscan.Result, 0)
	if report != nil {
		for _, result := range report.Results {
			if result != nil && (includeNonOpen || result.State == portscan.StateOpen) {
				results = append(results, result)
			}
		}
	}
	response := map[string]any{"results": results, "count": len(results), "targets": targets}
	if report != nil {
		response["stats"] = report.Stats
		response["hosts"] = report.Hosts
		response["duration_ms"] = report.DurationMS
		response["truncated"] = report.Canceled || report.Incomplete
	}
	return response
}

func (s *server) handleActivePortscanStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	s.portscanMu.RLock()
	job := s.portscanJobs[id]
	s.portscanMu.RUnlock()
	if job == nil {
		writeError(w, 404, "scan not found")
		return
	}
	offset := queryInt(r, "offset", 0)
	limit := queryInt(r, "limit", 500)
	if offset < 0 {
		offset = 0
	}
	if limit < 1 || limit > 5000 {
		limit = 500
	}
	job.mu.RLock()
	offset = min(offset, len(job.Results))
	end := offset + min(limit, len(job.Results)-offset)
	page := append([]*portscan.Result(nil), job.Results[offset:end]...)
	response := map[string]any{
		"scan_id": job.ID, "status": job.Status, "error": job.Error,
		"started_at": job.StartedAt, "finished_at": job.FinishedAt,
		"progress": job.Progress, "results": page, "offset": offset,
		"limit": limit, "result_total": len(job.Results), "has_more": end < len(job.Results),
		"resumable": s.dbReady,
	}
	if job.Report != nil {
		response["stats"] = job.Report.Stats
		response["hosts"] = job.Report.Hosts
		response["duration_ms"] = job.Report.DurationMS
	}
	job.mu.RUnlock()
	writeJSON(w, 200, response)
}

func (s *server) handleActivePortscanCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeError(w, 405, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	s.portscanMu.RLock()
	job := s.portscanJobs[id]
	s.portscanMu.RUnlock()
	if job == nil {
		writeError(w, 404, "scan not found")
		return
	}
	job.mu.RLock()
	cancel := job.cancel
	status := job.Status
	job.mu.RUnlock()
	if status == "running" && cancel != nil {
		cancel()
	}
	writeJSON(w, 200, map[string]any{"scan_id": id, "status": "canceling"})
}

func queryInt(r *http.Request, key string, fallback int) int {
	value := strings.TrimSpace(r.URL.Query().Get(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

// ---- /api/active/dnsadv ----

type dnsadvReq struct {
	Domain               string   `json:"domain"`
	Subdomains           []string `json:"subdomains"`
	SubdomainsCSV        string   `json:"subdomains_csv"`
	Mode                 string   `json:"mode"` // both|axfr|takeover
	Resolvers            []string `json:"resolvers"`
	AXFRTimeoutSec       int      `json:"axfr_timeout_sec"`
	TakeoverConcurrency  int      `json:"takeover_concurrency"`
	TakeoverTimeoutSec   int      `json:"takeover_timeout_sec"`
	IncludeInformational bool     `json:"include_informational"`
	HardTimeoutSec       int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveDNSAdv(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req dnsadvReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	subs := mergeTargets(req.Subdomains, req.SubdomainsCSV)
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "both"
	}
	if req.Domain == "" && mode != "takeover" {
		writeError(w, 400, "domain required for axfr/both mode")
		return
	}
	if mode == "takeover" && len(subs) == 0 {
		writeError(w, 400, "subdomains required for takeover mode")
		return
	}
	if len(subs) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many subdomains (%d > %d)", len(subs), activeMaxTargets))
		return
	}
	if req.TakeoverConcurrency > activeMaxConcurrency {
		req.TakeoverConcurrency = activeMaxConcurrency
	}

	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := dnsadv.Config{
		Mode:                mode,
		Resolvers:           req.Resolvers,
		UseSystemResolver:   len(req.Resolvers) == 0,
		AXFRTimeout:         time.Duration(maxInt(req.AXFRTimeoutSec, 1)) * time.Second,
		TakeoverConcurrency: req.TakeoverConcurrency,
		TakeoverHTTPTimeout: time.Duration(maxInt(req.TakeoverTimeoutSec, 1)) * time.Second,
		IncludeUnvulnerable: req.IncludeInformational,
	}
	scanner := dnsadv.New(cfg)
	t0 := time.Now()
	result := scanner.Scan(ctx, req.Domain, subs)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/jscrawl ----

type jscrawlReq struct {
	FollowDocumentLinks  *bool    `json:"follow_document_links,omitempty"`
	DynamicBrowser       *bool    `json:"dynamic_browser,omitempty"`
	DiscoverApplications *bool    `json:"discover_applications,omitempty"`
	ParseAPIDocs         *bool    `json:"parse_api_docs,omitempty"`
	FollowDiscovered     *bool    `json:"follow_discovered,omitempty"`
	Seeds                []string `json:"seeds"`
	SeedsCSV             string   `json:"seeds_csv"`
	MaxDepth             int      `json:"max_depth"`
	MaxPages             int      `json:"max_pages"`
	Concurrency          int      `json:"concurrency"`
	TimeoutSec           int      `json:"timeout_sec"`
	MaxBodyMB            int      `json:"max_body_mb"`
	SameHostOnly         bool     `json:"same_host_only"`
	AllowExternalJS      bool     `json:"allow_external_js"`
	MaxInlineScripts     int      `json:"max_inline_scripts,omitempty"`
	FollowRedirects      bool     `json:"follow_redirects"`
	UserAgent            string   `json:"user_agent"`
	HardTimeoutSec       int      `json:"hard_timeout_sec"`
	// HistoricalSnapshots is server-generated provenance for auto_wayback
	// runs. URL is the project-scoped logical URL; SnapshotURL is fetched.
	HistoricalSnapshots []jscrawl.HistoricalSnapshot `json:"historical_snapshots,omitempty"`
	// Automatic archive recovery retains missing/permission-denied observations
	// while requesting only temporary failures. Explicit manual retries default
	// to retrying all failed observations.
	RetryTransientOnly bool `json:"retry_transient_only,omitempty"`

	// ---- katana-compat extensions ----
	Headers         map[string]string `json:"headers,omitempty"`
	Cookie          string            `json:"cookie,omitempty"`
	Proxy           string            `json:"proxy,omitempty"`
	KnownFiles      bool              `json:"known_files,omitempty"`
	FetchSourceMaps bool              `json:"fetch_source_maps,omitempty"`
	ExtractForms    bool              `json:"extract_forms,omitempty"`
	ExcludePatterns []string          `json:"exclude_patterns,omitempty"`
	IncludeHosts    []string          `json:"include_hosts,omitempty"`
	MaxRetries      int               `json:"max_retries,omitempty"`
	RatePerSecond   int               `json:"rate_per_second,omitempty"`

	// ---- katana-compat scope/filter (round 2) ----
	MatchRegex        []string `json:"match_regex,omitempty"`
	ExtensionMatch    []string `json:"extension_match,omitempty"`
	ExtensionFilter   []string `json:"extension_filter,omitempty"`
	FieldScope        string   `json:"field_scope,omitempty"`
	IgnoreQueryParams bool     `json:"ignore_query_params,omitempty"`
	CrawlDurationSec  int      `json:"crawl_duration_sec,omitempty"`

	// ---- external katana shell-out ----
	UseExternalKatana bool   `json:"use_external_katana,omitempty"`
	KatanaBin         string `json:"katana_bin,omitempty"`
	HeadlessKatana    bool   `json:"headless_katana,omitempty"`

	// ---- AST endpoint extractor ----
	UseAST *bool `json:"use_ast,omitempty"`
}

func jscrawlUseAST(value *bool) bool {
	if value == nil {
		return true
	}
	return *value
}

func (s *server) handleActiveJSCrawl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req jscrawlReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	seeds := mergeTargets(req.Seeds, req.SeedsCSV)
	// Normalize each seed: ensure scheme prefix.
	for i, s := range seeds {
		if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
			seeds[i] = "https://" + s
		}
	}
	if len(seeds) == 0 {
		writeError(w, 400, "seeds required")
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}

	ctx, cancel := s.jsCrawlNetworkCtx(r, req.HardTimeoutSec, req.Proxy)
	defer cancel()

	cfg := jscrawl.Config{
		FollowDocumentLinks:  req.FollowDocumentLinks,
		DynamicBrowser:       req.DynamicBrowser,
		DiscoverApplications: req.DiscoverApplications, ParseAPIDocs: req.ParseAPIDocs, FollowDiscovered: req.FollowDiscovered,
		Seeds:            seeds,
		MaxDepth:         req.MaxDepth,
		MaxPages:         req.MaxPages,
		Concurrency:      req.Concurrency,
		Timeout:          time.Duration(maxInt(req.TimeoutSec, 0)) * time.Second,
		MaxBodyBytes:     int64(req.MaxBodyMB) * 1024 * 1024,
		SameHostOnly:     req.SameHostOnly,
		AllowExternalJS:  req.AllowExternalJS,
		MaxInlineScripts: req.MaxInlineScripts,
		FollowRedirects:  req.FollowRedirects,
		UserAgent:        req.UserAgent,

		Headers:         req.Headers,
		Cookie:          req.Cookie,
		Proxy:           req.Proxy,
		KnownFiles:      req.KnownFiles,
		FetchSourceMaps: req.FetchSourceMaps,
		ExtractForms:    req.ExtractForms,
		ExcludePatterns: req.ExcludePatterns,
		IncludeHosts:    req.IncludeHosts,
		MaxRetries:      req.MaxRetries,
		RatePerSecond:   req.RatePerSecond,

		MatchRegex:        req.MatchRegex,
		ExtensionMatch:    req.ExtensionMatch,
		ExtensionFilter:   req.ExtensionFilter,
		FieldScope:        req.FieldScope,
		IgnoreQueryParams: req.IgnoreQueryParams,
		CrawlDurationSec:  req.CrawlDurationSec,

		UseExternalKatana: req.UseExternalKatana,
		KatanaBin:         req.KatanaBin,
		HeadlessKatana:    req.HeadlessKatana,

		UseAST: jscrawlUseAST(req.UseAST),
	}
	s.prepareHaECrawl(r.Context(), &cfg)
	t0 := time.Now()
	result := jscrawl.Crawl(ctx, cfg)
	assetXIngest := s.ingestAssetX(hae.IngestRequest{
		Task: assetXTask("ghost-js-legacy-"+randomID(), "Legacy JavaScript intelligence", strings.Join(seeds, ","), "done", len(result.Pages), map[string]any{
			"entrypoint": "legacy-active-jscrawl",
		}),
		Assets: jsAssetsForAssetX(result, time.Now().UTC()),
	})
	haeReport := s.reportHaECrawl(result, map[string]any{"entrypoint": "legacy-active-jscrawl"})
	writeJSON(w, 200, map[string]any{
		"result":        result,
		"duration_ms":   time.Since(t0).Milliseconds(),
		"truncated":     ctx.Err() == context.DeadlineExceeded,
		"assetx_ingest": assetXIngest,
		"hae_report":    haeReport,
	})
}

// handleKatanaStatus reports whether an external katana binary is available.
// The dashboard polls this on tab activation to decide whether to enable the
// "use external katana" toggle and to surface the install hint when missing.
//
// Optional query: ?bin=/abs/path/to/katana to test a non-PATH override.
func (s *server) handleKatanaStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	override := strings.TrimSpace(r.URL.Query().Get("bin"))
	info := katana.Detect(override)
	writeJSON(w, 200, info)
}

// ---- /api/active/tlscert ----

type tlscertReq struct {
	Targets        []string `json:"targets"`
	TargetsCSV     string   `json:"targets_csv"`
	CTLogDomains   []string `json:"ctlog_domains"`
	FaviconURLs    []string `json:"favicon_urls"`
	DoLiveTLS      bool     `json:"do_live_tls"`
	DoCrtSh        bool     `json:"do_crtsh"`
	DoFavicon      bool     `json:"do_favicon"`
	Concurrency    int      `json:"concurrency"`
	TLSTimeoutSec  int      `json:"tls_timeout_sec"`
	HTTPTimeoutSec int      `json:"http_timeout_sec"`
	CrtShMaxRows   int      `json:"crtsh_max_rows"`
	UserAgent      string   `json:"user_agent"`
	HardTimeoutSec int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveTLSCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req tlscertReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	targets := mergeTargets(req.Targets, req.TargetsCSV)
	if len(targets) == 0 && len(req.FaviconURLs) == 0 && len(req.CTLogDomains) == 0 {
		writeError(w, 400, "must provide at least one of: targets, favicon_urls, ctlog_domains")
		return
	}
	if len(targets) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many targets (%d > %d)", len(targets), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}

	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := tlscert.Config{
		Targets:      targets,
		CTLogDomains: req.CTLogDomains,
		FaviconURLs:  req.FaviconURLs,
		DoLiveTLS:    req.DoLiveTLS,
		DoCrtSh:      req.DoCrtSh,
		DoFavicon:    req.DoFavicon,
		Concurrency:  req.Concurrency,
		TLSTimeout:   time.Duration(maxInt(req.TLSTimeoutSec, 1)) * time.Second,
		HTTPTimeout:  time.Duration(maxInt(req.HTTPTimeoutSec, 1)) * time.Second,
		CrtShMaxRows: req.CrtShMaxRows,
		UserAgent:    req.UserAgent,
	}
	t0 := time.Now()
	result := tlscert.Run(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/dnsrecord ----

type dnsrecordReq struct {
	Domain         string   `json:"domain"`
	Domains        []string `json:"domains"`
	Resolvers      []string `json:"resolvers"`
	DKIMSelectors  []string `json:"dkim_selectors"`
	SRVLabels      []string `json:"srv_labels"`
	SkipSRV        bool     `json:"skip_srv"`
	SkipDKIM       bool     `json:"skip_dkim"`
	Concurrency    int      `json:"concurrency"`
	TimeoutSec     int      `json:"timeout_sec"`
	HardTimeoutSec int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveDNSRecord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req dnsrecordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	domains := mergeDomains(req.Domain, req.Domains)
	if len(domains) == 0 {
		writeError(w, 400, "domain / domains required")
		return
	}
	if len(domains) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many domains (%d > %d)", len(domains), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := dnsrecord.Config{
		Resolvers:         req.Resolvers,
		UseSystemResolver: len(req.Resolvers) == 0,
		Timeout:           secondsDuration(req.TimeoutSec),
		Concurrency:       req.Concurrency,
		DKIMSelectors:     req.DKIMSelectors,
		SRVLabels:         req.SRVLabels,
		SkipSRV:           req.SkipSRV,
		SkipDKIM:          req.SkipDKIM,
	}
	t0 := time.Now()
	results := make([]*dnsrecord.Result, 0, len(domains))
	for _, d := range domains {
		if ctx.Err() != nil {
			break
		}
		results = append(results, dnsrecord.Lookup(ctx, d, cfg))
	}
	writeJSON(w, 200, map[string]any{
		"results":     results,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/sensifile ----

type sensifileReq struct {
	BaseURLs          []string `json:"base_urls"`
	BaseURLsCSV       string   `json:"base_urls_csv"`
	Paths             []string `json:"paths"`
	IncludeMediumOnly bool     `json:"include_medium_only"`
	Concurrency       int      `json:"concurrency"`
	TimeoutSec        int      `json:"timeout_sec"`
	MaxBodyBytes      int64    `json:"max_body_bytes"`
	FollowRedirects   bool     `json:"follow_redirects"`
	UserAgent         string   `json:"user_agent"`
	HardTimeoutSec    int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveSensifile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req sensifileReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	urls := mergeTargets(req.BaseURLs, req.BaseURLsCSV)
	if len(urls) == 0 {
		writeError(w, 400, "base_urls required")
		return
	}
	if len(urls) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many base_urls (%d > %d)", len(urls), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := sensifile.Config{
		BaseURLs:          urls,
		Paths:             req.Paths,
		IncludeMediumOnly: req.IncludeMediumOnly,
		Concurrency:       req.Concurrency,
		Timeout:           secondsDuration(req.TimeoutSec),
		MaxBodyBytes:      req.MaxBodyBytes,
		FollowRedirects:   req.FollowRedirects,
		UserAgent:         req.UserAgent,
	}
	t0 := time.Now()
	result := sensifile.Scan(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/cdninfo ----

type cdninfoReq struct {
	Hosts             []string `json:"hosts"`
	HostsCSV          string   `json:"hosts_csv"`
	Resolvers         []string `json:"resolvers"`
	HTTPTimeoutSec    int      `json:"http_timeout_sec"`
	DNSTimeoutSec     int      `json:"dns_timeout_sec"`
	Concurrency       int      `json:"concurrency"`
	SkipOriginHunt    bool     `json:"skip_origin_hunt"`
	DoPassiveDNS      bool     `json:"do_passive_dns"`
	PassiveSources    []string `json:"passive_sources"`
	MaxPassiveRecords int      `json:"max_passive_records"`
	UserAgent         string   `json:"user_agent"`
	HardTimeoutSec    int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveCDNInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req cdninfoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	hosts := mergeTargets(req.Hosts, req.HostsCSV)
	if len(hosts) == 0 {
		writeError(w, 400, "hosts required")
		return
	}
	if len(hosts) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many hosts (%d > %d)", len(hosts), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	appCfg := s.configSnapshot()
	cfg := cdninfo.Config{
		Hosts:             hosts,
		Resolvers:         req.Resolvers,
		UseSystemResolver: len(req.Resolvers) == 0,
		HTTPTimeout:       secondsDuration(req.HTTPTimeoutSec),
		DNSTimeout:        secondsDuration(req.DNSTimeoutSec),
		Concurrency:       req.Concurrency,
		SkipOriginHunt:    req.SkipOriginHunt,
		DoPassiveDNS:      req.DoPassiveDNS,
		PassiveSources:    req.PassiveSources,
		MaxPassiveRecords: req.MaxPassiveRecords,
		SecurityTrailsKey: sourceConfigKey(appCfg.GetSourceConfig("securitytrails")),
		VirusTotalKey:     sourceConfigKey(appCfg.GetSourceConfig("virustotal")),
		UserAgent:         req.UserAgent,
	}
	t0 := time.Now()
	result := cdninfo.Detect(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/asn ----

type asnReq struct {
	Inputs            []string `json:"inputs"`
	InputsCSV         string   `json:"inputs_csv"`
	ResolveHostnames  bool     `json:"resolve_hostnames"`
	SkipIPv6          bool     `json:"skip_ipv6"`
	MaxASNs           int      `json:"max_asns"`
	MaxPrefixesPerASN int      `json:"max_prefixes_per_asn"`
	HTTPTimeoutSec    int      `json:"http_timeout_sec"`
	Concurrency       int      `json:"concurrency"`
	UserAgent         string   `json:"user_agent"`
	HardTimeoutSec    int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveASN(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req asnReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	inputs := mergeTargets(req.Inputs, req.InputsCSV)
	if len(inputs) == 0 {
		writeError(w, 400, "inputs required")
		return
	}
	if len(inputs) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many inputs (%d > %d)", len(inputs), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := asn.Config{
		Inputs:            inputs,
		ResolveHostnames:  req.ResolveHostnames,
		SkipIPv6:          req.SkipIPv6,
		MaxASNs:           req.MaxASNs,
		MaxPrefixesPerASN: req.MaxPrefixesPerASN,
		HTTPTimeout:       secondsDuration(req.HTTPTimeoutSec),
		Concurrency:       req.Concurrency,
		UserAgent:         req.UserAgent,
	}
	t0 := time.Now()
	result := asn.Lookup(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/whoisrdap ----

type whoisrdapReq struct {
	Inputs            []string `json:"inputs"`
	InputsCSV         string   `json:"inputs_csv"`
	DoRDAP            bool     `json:"do_rdap"`
	DoWHOIS           bool     `json:"do_whois"`
	DoReverseWHOIS    bool     `json:"do_reverse_whois"`
	MaxSiblingDomains int      `json:"max_sibling_domains"`
	HTTPTimeoutSec    int      `json:"http_timeout_sec"`
	WHOISTimeoutSec   int      `json:"whois_timeout_sec"`
	Concurrency       int      `json:"concurrency"`
	UserAgent         string   `json:"user_agent"`
	HardTimeoutSec    int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveWhoisRDAP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req whoisrdapReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	inputs := mergeTargets(req.Inputs, req.InputsCSV)
	if len(inputs) == 0 {
		writeError(w, 400, "inputs required")
		return
	}
	if len(inputs) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many inputs (%d > %d)", len(inputs), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	appCfg := s.configSnapshot()
	cfg := whoisrdap.Config{
		Inputs:            inputs,
		DoRDAP:            req.DoRDAP,
		DoWHOIS:           req.DoWHOIS,
		DoReverseWHOIS:    req.DoReverseWHOIS,
		ReverseWhoisKey:   sourceConfigKey(appCfg.GetSourceConfig("whois_reverse")),
		MaxSiblingDomains: req.MaxSiblingDomains,
		HTTPTimeout:       secondsDuration(req.HTTPTimeoutSec),
		WHOISTimeout:      secondsDuration(req.WHOISTimeoutSec),
		Concurrency:       req.Concurrency,
		UserAgent:         req.UserAgent,
	}
	t0 := time.Now()
	result := whoisrdap.Lookup(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- /api/active/webmeta ----

type webmetaReq struct {
	Targets         []string `json:"targets"`
	TargetsCSV      string   `json:"targets_csv"`
	Concurrency     int      `json:"concurrency"`
	TimeoutSec      int      `json:"timeout_sec"`
	MaxBodyKB       int      `json:"max_body_kb"`
	MaxSitemapURLs  int      `json:"max_sitemap_urls"`
	MaxSitemaps     int      `json:"max_sitemaps"`
	FetchRobots     bool     `json:"fetch_robots"`
	FetchSitemap    bool     `json:"fetch_sitemap"`
	FollowRedirects bool     `json:"follow_redirects"`
	TryHTTPFallback bool     `json:"try_http_fallback"`
	SkipTLSVerify   bool     `json:"skip_tls_verify"`
	UserAgent       string   `json:"user_agent"`
	HardTimeoutSec  int      `json:"hard_timeout_sec"`
}

func (s *server) handleActiveWebMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req webmetaReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "bad json: "+err.Error())
		return
	}
	targets := mergeTargets(req.Targets, req.TargetsCSV)
	if len(targets) == 0 {
		writeError(w, 400, "targets required")
		return
	}
	if len(targets) > activeMaxTargets {
		writeError(w, 400, fmt.Sprintf("too many targets (%d > %d)", len(targets), activeMaxTargets))
		return
	}
	if req.Concurrency > activeMaxConcurrency {
		req.Concurrency = activeMaxConcurrency
	}
	ctx, cancel := s.activeNetworkCtx(r, req.HardTimeoutSec, "")
	defer cancel()

	cfg := webmeta.Config{
		Targets:         targets,
		Concurrency:     req.Concurrency,
		Timeout:         secondsDuration(req.TimeoutSec),
		MaxBodyBytes:    int64(req.MaxBodyKB) * 1024,
		MaxSitemapURLs:  req.MaxSitemapURLs,
		MaxSitemaps:     req.MaxSitemaps,
		FetchRobots:     req.FetchRobots,
		FetchSitemap:    req.FetchSitemap,
		FollowRedirects: req.FollowRedirects,
		TryHTTPFallback: req.TryHTTPFallback,
		SkipTLSVerify:   req.SkipTLSVerify,
		UserAgent:       req.UserAgent,
	}
	t0 := time.Now()
	result := webmeta.Collect(ctx, cfg)
	writeJSON(w, 200, map[string]any{
		"result":      result,
		"duration_ms": time.Since(t0).Milliseconds(),
		"truncated":   ctx.Err() == context.DeadlineExceeded,
	})
}

// ---- helpers ----

// mergeDomains combines a single-string domain field with a list, deduping.
func mergeDomains(single string, list []string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			return
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}
	if single != "" {
		for _, p := range splitCSV(single) {
			add(p)
		}
	}
	for _, raw := range list {
		for _, p := range splitCSV(raw) {
			add(p)
		}
	}
	return out
}

// mergeTargets combines a list and a single CSV string, deduping.
func mergeTargets(list []string, csv string) []string {
	return mergeDomains(csv, list)
}

// splitCSV splits a string on whitespace, comma, semicolon, or newline.
func splitCSV(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
}

// maxInt returns the larger of a, b. (Avoids importing math from this small file.)
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func secondsDuration(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func sourceConfigKey(cfg map[string]any) string {
	if cfg == nil {
		return ""
	}
	if v, ok := cfg["key"].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}
