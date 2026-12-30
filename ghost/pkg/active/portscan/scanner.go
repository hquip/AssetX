package portscan

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hquip/agent_ai/pkg/netx"
	"unicode"
)

// defaultTop100 is the embedded nmap top-100 TCP ports list, sorted by port
// number. Source: https://github.com/nmap/nmap/blob/master/nmap-services
//
//go:embed data/top100.txt
var defaultTop100 []byte

// defaultTop1000 is the embedded nmap top-1000 TCP ports list, sorted by port
// number.
//
//go:embed data/top1000.txt
var defaultTop1000 []byte

// Scanner drives a port-scan run. Construct via New; safe to reuse.
type Scanner struct {
	cfg Config
}

// New constructs a Scanner with the given config. Config is normalised in
// place; effective values can be inspected via Config().
func New(cfg Config) *Scanner {
	cfg.Normalize()
	return &Scanner{cfg: cfg}
}

// Config returns the effective (normalised) configuration.
func (s *Scanner) Config() Config { return s.cfg }

// ProgressFunc is the compatibility callback used by Run. It retains the old
// contract: lastResult is non-nil only for an open result.
type ProgressFunc func(done, total int, last *Result)

// Run executes the scan. Targets may be hostnames or IP literals; if the input
// has a trailing ":port", that single port supplements the configured port
// list FOR THAT TARGET ONLY (useful when callers already know about a few
// custom ports per host).
func (s *Scanner) Run(ctx context.Context, targets []string, progress ProgressFunc) ([]*Result, error) {
	report, err := s.RunReport(ctx, targets, func(ev ProgressEvent) {
		if progress == nil {
			return
		}
		var open *Result
		if ev.Result != nil && ev.Result.State == StateOpen {
			open = ev.Result
		}
		progress(ev.Done, ev.Total, open)
	})
	if err != nil {
		return nil, err
	}
	out := make([]*Result, 0, report.Stats.Open)
	for _, result := range report.Results {
		if result != nil && result.State == StateOpen {
			out = append(out, result)
		}
	}
	return out, nil
}

// RunReport executes TCP, UDP, or both transports and returns a record for
// every completed attempt. It is the preferred API for dashboards, retries,
// and checkpoint consumers; Run above remains the open-only compatibility API.
func (s *Scanner) RunReport(ctx context.Context, targets []string, progress ReportProgressFunc) (*ScanReport, error) {
	ports, err := s.resolvePorts()
	if err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		return nil, errors.New("portscan: empty port list after resolution")
	}
	cleanedTargets := dedupTargets(targets)
	if len(cleanedTargets) == 0 {
		return nil, errors.New("portscan: no targets")
	}

	protocols := s.protocols()
	if len(protocols) == 0 {
		return nil, errors.New("portscan: no scan protocols")
	}
	hosts, total, skipped, err := s.planJobs(ctx, cleanedTargets, ports, protocols)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}

	if total == 0 {
		if skipped > 0 || err != nil {
			report := &ScanReport{StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Canceled: err != nil, Stats: ScanStats{Total: skipped, Skipped: skipped}}
			report.Results = append(report.Results, s.cfg.ResumeResults...)
			for _, result := range s.cfg.ResumeResults {
				incrementStats(&report.Stats, result)
			}
			report.DurationMS = report.FinishedAt.Sub(report.StartedAt).Milliseconds()
			report.Hosts = mergeHostSummaries(report.Results)
			return report, nil
		}
		return nil, errors.New("portscan: all targets or ports excluded")
	}
	started := time.Now().UTC()
	startedAt := time.Now()
	scanTypeUsed := ScanTypeConnect
	fallbackReason := ""
	var synDiscovered *synDiscoveryResult

	var preConfirmed map[ipPort][]*Result
	attemptSYN, reason := s.shouldAttemptSYN(protocols)
	if !attemptSYN {
		fallbackReason = reason
	} else {
		// Stream SYN-discovered open ports through TCP confirmation immediately
		// as SYN-ACKs arrive, rather than waiting for all 65,535 ports to finish.
		hostsByIP := make(map[string][]*scanHost, len(hosts))
		for _, h := range hosts {
			hostsByIP[h.ip] = append(hostsByIP[h.ip], h)
		}
		portWanted := make(map[int]struct{}, len(ports))
		for _, p := range ports {
			portWanted[p] = struct{}{}
		}
		var streamMu sync.Mutex
		preConfirmed = make(map[ipPort][]*Result)
		streamStats := ScanStats{Total: total + skipped, Skipped: skipped}
		for _, result := range s.cfg.ResumeResults {
			incrementStats(&streamStats, result)
		}
		streamCh := make(chan ipPort, 256)
		var streamWG sync.WaitGroup
		streamWorkers := 16
		if s.cfg.MaxConcurrency > 0 && s.cfg.MaxConcurrency < streamWorkers {
			streamWorkers = s.cfg.MaxConcurrency
		}
		for i := 0; i < streamWorkers; i++ {
			streamWG.Add(1)
			go func() {
				defer streamWG.Done()
				for item := range streamCh {
					if ctx.Err() != nil {
						return
					}
					var confirmed []*Result
					for _, h := range hostsByIP[item.ip] {
						if _, done := h.resume[scanPort{port: item.port, transport: "tcp"}]; done {
							continue
						}
						for _, t := range h.targets {
							if _, ok := portWanted[item.port]; !ok && t.extraPort != item.port {
								continue
							}
							res := s.probeTCP(ctx, t.input, t.host, h.ip, item.port)
							if res == nil || res.State != StateOpen {
								// Only stream confirmed-open results; if an early TCP confirm
								// timed out while SYN traffic was active, leave it out of
								// preConfirmed so runSYNConfirmReport retries it cleanly.
								continue
							}
							confirmed = append(confirmed, res)
							streamMu.Lock()
							streamStats.Completed++
							incrementStats(&streamStats, res)
							evStats := streamStats
							if progress != nil {
								progress(ProgressEvent{
									Done:   evStats.Completed + evStats.Skipped,
									Total:  evStats.Total,
									Result: res,
									Stats:  evStats,
								})
							}
							streamMu.Unlock()
						}
					}
					if len(confirmed) > 0 {
						streamMu.Lock()
						preConfirmed[item] = append(preConfirmed[item], confirmed...)
						streamMu.Unlock()
					}
				}
			}()
		}
		onOpen := func(ip string, port int) {
			select {
			case streamCh <- ipPort{ip: ip, port: port}:
			default:
				// Channel full; port will still be confirmed in runSYNConfirmReport.
			}
		}
		discovered, synErr := s.runSYNDiscovery(ctx, hosts, ports, onOpen)
		close(streamCh)
		streamWG.Wait()
		if synErr != nil {
			if ctx.Err() != nil {
				report := &ScanReport{
					StartedAt:  started,
					FinishedAt: time.Now().UTC(),
					Canceled:   true,
					ScanType:   ScanTypeSYN,
					Results:    append([]*Result(nil), s.cfg.ResumeResults...),
					Stats:      ScanStats{Total: total + skipped, Skipped: skipped, Canceled: total},
				}
				for _, result := range s.cfg.ResumeResults {
					incrementStats(&report.Stats, result)
				}
				report.DurationMS = report.FinishedAt.Sub(report.StartedAt).Milliseconds()
				report.Hosts = mergeHostSummaries(report.Results)
				return report, nil
			}
			fallbackReason = synErr.Error()
		} else {
			scanTypeUsed = ScanTypeSYN
			synDiscovered = &discovered
		}
	}

	if synDiscovered != nil {
		return s.runSYNConfirmReport(ctx, hosts, ports, protocols, total, skipped, started, startedAt, *synDiscovered, preConfirmed, progress)
	}

	resultsCh := make(chan *Result, 64)
	adaptive := newAdaptiveGate(s.cfg)

	var wg sync.WaitGroup
	dispatch := func(j scanJob) {
		if !adaptive.acquire(ctx) {
			return
		}
		defer adaptive.release()
		select {
		case <-ctx.Done():
			return
		default:
		}
		var res *Result
		if j.transport == "udp" {
			res = s.probeUDP(ctx, j.input, j.host, j.ip, j.port)
		} else {
			res = s.probeTCP(ctx, j.input, j.host, j.ip, j.port)
		}
		if res == nil || (ctx.Err() != nil && res.State != StateOpen) {
			return
		}
		adaptive.feedback(res)
		if res.State == StateOpen {
			resultsCh <- res
			return
		}
		select {
		case resultsCh <- res:
		case <-ctx.Done():
		}
	}

	workerCount := s.cfg.MaxConcurrency
	if workerCount > total {
		workerCount = total
	}
	if workerCount < 1 {
		workerCount = 1
	}
	jobCh := make(chan scanJob, workerCount)
	completed := make(chan *scanHost, workerCount)
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j, ok := <-jobCh:
					if !ok {
						return
					}
					dispatch(j)
					select {
					case completed <- j.address:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	go streamJobs(ctx, hosts, total, s.cfg.PerHostConcurrency, ports, protocols, jobCh, completed)
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	report := &ScanReport{
		StartedAt:      started,
		Results:        append([]*Result(nil), s.cfg.ResumeResults...),
		Stats:          ScanStats{Total: total + skipped, Skipped: skipped},
		ScanType:       scanTypeUsed,
		FallbackReason: fallbackReason,
	}
	for _, result := range s.cfg.ResumeResults {
		incrementStats(&report.Stats, result)
	}
	for r := range resultsCh {
		if r == nil {
			continue
		}
		report.Results = append(report.Results, r)
		report.Stats.Completed++
		incrementStats(&report.Stats, r)
		report.Stats.CurrentConcurrency = adaptive.current()
		elapsed := time.Since(startedAt).Seconds()
		if elapsed > 0 {
			report.Stats.AverageRate = float64(report.Stats.Completed) / elapsed
		}
		if progress != nil {
			progress(ProgressEvent{Done: report.Stats.Completed + report.Stats.Skipped, Total: report.Stats.Total, Result: r, Stats: report.Stats, Rate: report.Stats.AverageRate})
		}
	}
	sort.Slice(report.Results, func(i, j int) bool {
		if report.Results[i].Target != report.Results[j].Target {
			return report.Results[i].Target < report.Results[j].Target
		}
		if report.Results[i].IP != report.Results[j].IP {
			return report.Results[i].IP < report.Results[j].IP
		}
		if report.Results[i].Port != report.Results[j].Port {
			return report.Results[i].Port < report.Results[j].Port
		}
		return report.Results[i].Transport < report.Results[j].Transport
	})
	report.Hosts = mergeHostSummaries(report.Results)
	report.FinishedAt = time.Now().UTC()
	report.DurationMS = report.FinishedAt.Sub(report.StartedAt).Milliseconds()
	report.Canceled = ctx.Err() != nil
	if report.Canceled {
		report.Stats.Canceled = report.Stats.Total - report.Stats.Completed - report.Stats.Skipped
		if report.Stats.Canceled < 0 {
			report.Stats.Canceled = 0
		}
	}
	return report, nil
}

type scanTarget struct {
	input, host string
	extraPort   int
}

type scanPort struct {
	port      int
	transport string
}

type scanHost struct {
	ip       string
	targets  []scanTarget
	resume   map[scanPort]struct{}
	target   int
	attempt  int
	pending  int
	inflight int
}

type scanJob struct {
	input, host, ip string
	port            int
	transport       string
	address         *scanHost
}

func (s *Scanner) planJobs(ctx context.Context, inputs []string, ports []int, protocols []string) ([]*scanHost, int, int, error) {
	targets := make([]scanTarget, 0, len(inputs))
	seen := make(map[string]bool, len(inputs))
	var names []string
	hasPort := func(port int) bool {
		i := sort.SearchInts(ports, port)
		return i < len(ports) && ports[i] == port
	}
	for _, input := range inputs {
		if err := ctx.Err(); err != nil {
			return nil, 0, 0, err
		}
		host, extra := splitHostExtraPort(input)
		if hasPort(extra) {
			extra = 0
		}
		targets = append(targets, scanTarget{input: input, host: host, extraPort: extra})
		if !s.cfg.SkipResolve && !seen[host] {
			seen[host] = true
			if _, _, err := net.ParseCIDR(host); err != nil && net.ParseIP(host) == nil {
				names = append(names, host)
			}
		}
	}
	lookups, err := resolveHostnames(ctx, names, netx.Resolver(ctx).LookupHost)
	if err != nil {
		return nil, 0, 0, err
	}
	resolved := make(map[string][]string, len(targets))
	resolvedCount := 0
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, 0, 0, err
		}
		host := target.host
		if _, ok := resolved[host]; ok {
			continue
		}
		ips, cidr, truncated := expandCIDR(ctx, host, s.cfg.MaxIPs-resolvedCount)
		if err := ctx.Err(); err != nil {
			return nil, 0, 0, err
		}
		if truncated {
			return nil, 0, 0, fmt.Errorf("portscan: CIDR %q exceeds max_ips=%d", host, s.cfg.MaxIPs)
		}
		if !cidr {
			var lookedUp bool
			ips, lookedUp = lookups[host]
			if !lookedUp {
				ips = []string{host}
			}
		}
		resolved[host] = ips
		resolvedCount += len(ips)
		if resolvedCount > s.cfg.MaxIPs {
			return nil, 0, 0, fmt.Errorf("portscan: resolved address count exceeds max_ips=%d", s.cfg.MaxIPs)
		}
	}

	resume := make(map[string]map[scanPort]struct{})
	baseSkipped := make(map[string]int)
	for _, key := range s.cfg.ResumeKeys {
		if err := ctx.Err(); err != nil {
			return nil, 0, 0, err
		}
		transport, addrPort, _ := strings.Cut(strings.ToLower(strings.TrimSpace(key)), "|")
		i := strings.LastIndexByte(addrPort, '|')
		if i < 0 || !containsString(protocols, transport) {
			continue
		}
		ip, rawPort := addrPort[:i], addrPort[i+1:]
		port, err := strconv.Atoi(rawPort)
		if err != nil || port <= 0 || strconv.Itoa(port) != rawPort {
			continue
		}
		if resume[ip] == nil {
			resume[ip] = make(map[scanPort]struct{})
		}
		entry := scanPort{port, transport}
		if _, exists := resume[ip][entry]; !exists && hasPort(port) {
			baseSkipped[ip]++
		}
		resume[ip][entry] = struct{}{}
	}
	byIP := make(map[string]*scanHost)
	var hosts []*scanHost
	var total, skipped int
	for _, target := range targets {
		for _, ip := range resolved[target.host] {
			if err := ctx.Err(); err != nil {
				return nil, 0, 0, err
			}
			if s.isExcluded(target.host, ip) {
				continue
			}
			key := strings.ToLower(strings.Trim(strings.TrimSpace(ip), "[]"))
			entries := resume[key]
			n := len(ports) * len(protocols)
			k := baseSkipped[key]
			if target.extraPort > 0 {
				n += len(protocols)
				for _, transport := range protocols {
					if _, ok := entries[scanPort{target.extraPort, transport}]; ok {
						k++
					}
				}
			}
			total += n - k
			skipped += k
			if k == n {
				continue
			}
			address := byIP[ip]
			if address == nil {
				address = &scanHost{ip: ip, resume: entries}
				byIP[ip] = address
				hosts = append(hosts, address)
			}
			address.targets = append(address.targets, target)
			address.pending += n - k
		}
	}
	return hosts, total, skipped, nil
}

func resolveHostnames(ctx context.Context, names []string, lookup func(context.Context, string) ([]string, error)) (map[string][]string, error) {
	resolved := make([][]string, len(names))
	indices := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < min(32, len(names)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range indices {
				if ctx.Err() != nil {
					return
				}
				hostCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				ips, _ := lookup(hostCtx, names[i])
				cancel()
				resolved[i] = dedupResolvedIPs(ips, names[i])
			}
		}()
	}
send:
	for i := range names {
		select {
		case <-ctx.Done():
			break send
		case indices <- i:
		}
	}
	close(indices)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	byName := make(map[string][]string, len(names))
	for i, name := range names {
		byName[name] = resolved[i]
	}
	return byName, nil
}

func (h *scanHost) nextJob(ctx context.Context, ports []int, protocols []string) (scanJob, bool) {
	for h.target < len(h.targets) && ctx.Err() == nil {
		target := h.targets[h.target]
		portIndex, protocolIndex := h.attempt/len(protocols), h.attempt%len(protocols)
		port := target.extraPort
		if portIndex < len(ports) {
			port = ports[portIndex]
		} else if portIndex > len(ports) || port <= 0 {
			h.target++
			h.attempt = 0
			continue
		}
		h.attempt++
		transport := protocols[protocolIndex]
		if _, ok := h.resume[scanPort{port, transport}]; ok {
			continue
		}
		return scanJob{input: target.input, host: target.host, ip: h.ip, port: port, transport: transport, address: h}, true
	}
	return scanJob{}, false
}

func streamJobs(ctx context.Context, ready []*scanHost, total, perHost int, ports []int, protocols []string, jobs chan<- scanJob, completed <-chan *scanHost) {
	defer close(jobs)
	// The ring holds only addresses with undispatched work and an available slot.
	head, size := 0, len(ready)
	push := func(h *scanHost) {
		ready[(head+size)%len(ready)] = h
		size++
	}
	var out chan<- scanJob
	var job scanJob
	for total > 0 && ctx.Err() == nil {
		if out == nil && size > 0 {
			h := ready[head]
			head = (head + 1) % len(ready)
			size--
			var ok bool
			job, ok = h.nextJob(ctx, ports, protocols)
			if !ok {
				return
			}
			out = jobs
		}
		select {
		case <-ctx.Done():
			return
		case out <- job:
			h := job.address
			h.pending--
			h.inflight++
			if h.pending > 0 && h.inflight < perHost {
				push(h)
			}
			out = nil
		case h := <-completed:
			h.inflight--
			total--
			if h.pending > 0 && h.inflight == perHost-1 {
				push(h)
			}
		}
	}
}

func (s *Scanner) protocols() []string {
	seen := map[string]struct{}{}
	var out []string
	var add func(string)
	add = func(raw string) {
		for _, value := range strings.FieldsFunc(strings.ToLower(strings.TrimSpace(raw)), func(r rune) bool {
			return r == ',' || r == ' ' || r == ';' || r == '/'
		}) {
			switch value {
			case "tcp", "udp":
				if _, ok := seen[value]; !ok {
					seen[value] = struct{}{}
					out = append(out, value)
				}
			case "both", "all":
				add("tcp")
				add("udp")
			}
		}
	}
	if len(s.cfg.Protocols) > 0 {
		for _, value := range s.cfg.Protocols {
			add(value)
		}
	}
	add(s.cfg.Protocol)
	if len(out) == 0 {
		return []string{"tcp"}
	}
	sort.Strings(out)
	return out
}

func (s *Scanner) isExcluded(host, ip string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	ip = strings.Trim(strings.ToLower(strings.TrimSpace(ip)), "[]")
	for _, raw := range s.cfg.ExcludeIPs {
		raw = strings.Trim(strings.ToLower(strings.TrimSpace(raw)), "[]")
		if raw == "" {
			continue
		}
		if strings.EqualFold(raw, host) || strings.EqualFold(raw, ip) {
			return true
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			if parsed := net.ParseIP(ip); parsed != nil && network.Contains(parsed) {
				return true
			}
		}
	}
	return false
}

func incrementStats(stats *ScanStats, result *Result) {
	if stats == nil || result == nil {
		return
	}
	switch result.State {
	case StateOpen:
		stats.Open++
	case StateClosed:
		stats.Closed++
	case StateFiltered:
		stats.Filtered++
	case StateTimeout:
		stats.Timeout++
	case StateReset:
		stats.Reset++
	case StateOpenFiltered:
		stats.OpenFiltered++
	default:
		stats.Errors++
	}
}

func mergeHostSummaries(results []*Result) []HostSummary {
	byTarget := map[string]*HostSummary{}
	for _, result := range results {
		if result == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(result.Target))
		host := byTarget[key]
		if host == nil {
			host = &HostSummary{Target: result.Target, Transports: map[string]int{}, States: map[string]int{}}
			byTarget[key] = host
		}
		if result.IP != "" && !containsString(host.IPs, result.IP) {
			host.IPs = append(host.IPs, result.IP)
		}
		host.Transports[result.Transport]++
		host.States[result.State]++
		if result.State == StateOpen && !containsInt(host.OpenPorts, result.Port) {
			host.OpenPorts = append(host.OpenPorts, result.Port)
		}
	}
	out := make([]HostSummary, 0, len(byTarget))
	for _, host := range byTarget {
		sort.Strings(host.IPs)
		sort.Ints(host.OpenPorts)
		out = append(out, *host)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsInt(values []int, wanted int) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

type adaptiveGate struct {
	adaptive  bool
	mu        sync.Mutex
	limit     int
	min       int
	max       int
	inflight  int
	sampleN   int
	sampleBad int
	changed   chan struct{}
}

func newAdaptiveGate(cfg Config) *adaptiveGate {
	return &adaptiveGate{adaptive: cfg.AdaptiveConcurrency, limit: cfg.Concurrency, min: cfg.MinConcurrency, max: cfg.MaxConcurrency}
}

func (g *adaptiveGate) acquire(ctx context.Context) bool {
	for ctx.Err() == nil {
		g.mu.Lock()
		if g.inflight < g.limit {
			g.inflight++
			g.mu.Unlock()
			return true
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-changed:
		}
	}
	return false
}

func (g *adaptiveGate) notifyLocked() {
	if g.changed != nil {
		close(g.changed)
		g.changed = nil
	}
}

func (g *adaptiveGate) release() {
	g.mu.Lock()
	if g.inflight > 0 {
		g.inflight--
		if g.inflight < g.limit {
			g.notifyLocked()
		}
	}
	g.mu.Unlock()
}

func (g *adaptiveGate) feedback(result *Result) {
	if result == nil || !g.adaptive {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sampleN++
	if result.State == StateError {
		g.sampleBad++
	}
	if g.sampleN < 16 {
		return
	}
	ratio := float64(g.sampleBad) / float64(g.sampleN)
	if ratio >= 0.45 && g.limit > g.min {
		g.limit -= maxInt(g.limit/4, 1)
		if g.limit < g.min {
			g.limit = g.min
		}
	} else if ratio <= 0.12 && g.limit < g.max {
		g.limit += maxInt(g.limit/8, 1)
		if g.limit > g.max {
			g.limit = g.max
		}
		if g.inflight < g.limit {
			g.notifyLocked()
		}
	}
	g.sampleN = 0
	g.sampleBad = 0
}

func (g *adaptiveGate) current() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limit
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func dedupResolvedIPs(ips []string, fallback string) []string {
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	if len(out) == 0 && strings.TrimSpace(fallback) != "" {
		return []string{strings.TrimSpace(fallback)}
	}
	return out
}

func expandCIDR(ctx context.Context, raw string, limit int) ([]string, bool, bool) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(raw))
	if err != nil || network == nil {
		return nil, false, false
	}
	if limit <= 0 {
		return nil, true, true
	}
	if v4 := ip.To4(); v4 != nil {
		network.IP = v4.Mask(network.Mask)
		ip = append(net.IP(nil), network.IP...)
	} else {
		network.IP = ip.Mask(network.Mask)
		ip = append(net.IP(nil), network.IP...)
	}
	out := make([]string, 0, minInt(limit, 256))
	for network.Contains(ip) {
		if ctx.Err() != nil {
			return nil, true, false
		}
		if len(out) >= limit {
			return out, true, true
		}
		out = append(out, ip.String())
		incrementIP(ip)
	}
	return out, true, false
}

func incrementIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// probeTCP attempts to connect to (ip:port) and always returns a result record.
// Behaviour:
//   - first attempt uses cfg.Timeout
//   - on transient failure, up to cfg.RetryPerPort retries use cfg.RetryTimeout
//   - cancellation via ctx propagates immediately
//   - banner is grabbed if cfg.GrabBanner is true and the service speaks first
func (s *Scanner) probeTCP(ctx context.Context, input, host, ip string, port int) *Result {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	maxAttempts := s.cfg.RetryPerPort + 1
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return &Result{Target: input, IP: ip, Port: port, Transport: "tcp", State: StateError, Error: ctx.Err().Error(), Attempts: attempt - 1}
		default:
		}
		timeout := s.cfg.Timeout
		if attempt > 1 {
			timeout = s.cfg.RetryTimeout
		}
		t0 := time.Now()
		conn, err := dialWithCtx(ctx, addr, timeout)
		if err != nil {
			lastErr = err
			if !shouldRetry(err) || attempt == maxAttempts {
				return tcpFailureResult(input, ip, port, attempt, time.Since(t0), err)
			}
			continue
		}
		latency := time.Since(t0).Milliseconds()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		banner := ""
		serviceHint := wellKnownService(port)
		grabUnsolicitedBanner := s.cfg.GrabBanner
		if s.cfg.ServiceDetection && (isLikelyTLSPort(port, serviceHint) || isLikelyHTTPPort(port, serviceHint)) {
			// HTTP/TLS services generally speak only after a client hello/request;
			// skip the idle banner wait and let the protocol probe identify them.
			grabUnsolicitedBanner = false
		}
		if grabUnsolicitedBanner {
			banner = grabBanner(conn, s.cfg.BannerTimeout, s.cfg.BannerMaxBytes)
		}
		_ = conn.Close()
		service, protocol := classifyBanner(port, banner)
		result := &Result{
			Target:     input,
			IP:         ip,
			Port:       port,
			Transport:  "tcp",
			State:      StateOpen,
			Service:    service,
			Banner:     banner,
			LatencyMS:  latency,
			Attempts:   attempt,
			Protocol:   protocol,
			Confidence: bannerConfidence(protocol, service, banner),
		}
		if s.cfg.ServiceDetection && (protocol == "" || serviceVersionFor(service, banner) == "") {
			if details := s.detectService(ctx, host, ip, port, service); details.Protocol != "" {
				result.Protocol = details.Protocol
				if details.Service != "" {
					result.Service = details.Service
				}
				result.HTTPStatus = details.HTTPStatus
				result.HTTPServer = details.HTTPServer
				result.TLSVersion = details.TLSVersion
				result.TLSSubject = details.TLSSubject
				result.TLSIssuer = details.TLSIssuer
				result.TLSSANs = details.TLSSANs
				result.ServiceVersion = details.ServiceVersion
				result.Confidence = details.Confidence
			}
		}
		if result.ServiceVersion == "" {
			result.ServiceVersion = serviceVersionFor(result.Service, result.Banner)
		}
		if result.Protocol == "" {
			result.Protocol = "tcp"
		}
		if s.cfg.OSFingerprint {
			result.OSGuess, result.OSConfidence = inferOS(result)
		}
		return result
	}
	return tcpFailureResult(input, ip, port, maxAttempts, 0, lastErr)
}

func tcpFailureResult(input, ip string, port, attempts int, latency time.Duration, err error) *Result {
	state := classifyTCPError(err)
	message := ""
	if err != nil {
		message = cleanError(err.Error())
	}
	return &Result{Target: input, IP: ip, Port: port, Transport: "tcp", State: state,
		Attempts: attempts, LatencyMS: latency.Milliseconds(), Error: message,
		Service: wellKnownService(port), Confidence: 0.05}
}

func classifyTCPError(err error) string {
	if err == nil {
		return StateError
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return StateTimeout
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "refused"), strings.Contains(lower, "actively refused"):
		return StateClosed
	case strings.Contains(lower, "reset"), strings.Contains(lower, "forcibly closed"):
		return StateReset
	case strings.Contains(lower, "unreachable"), strings.Contains(lower, "no route"), strings.Contains(lower, "network is down"), strings.Contains(lower, "permission"):
		return StateFiltered
	default:
		return StateError
	}
}

func cleanError(message string) string {
	message = strings.Join(strings.Fields(message), " ")
	if len(message) > 240 {
		message = message[:240]
	}
	return message
}

// probeUDP uses a protocol-neutral datagram for unknown ports and a minimal,
// read-only greeting for common UDP services. A timeout is deliberately
// reported as open|filtered because UDP cannot distinguish silence from a
// firewall drop without an ICMP response.
func (s *Scanner) probeUDP(ctx context.Context, input, host, ip string, port int) *Result {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	maxAttempts := s.cfg.RetryPerPort + 1
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil
		}
		timeout := s.cfg.Timeout
		if attempt > 1 {
			timeout = s.cfg.RetryTimeout
		}
		t0 := time.Now()
		conn, err := dialUDPWithCtx(ctx, addr, timeout)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if shouldRetry(err) && attempt < maxAttempts {
				continue
			}
			return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: classifyTCPError(err), Error: cleanError(err.Error()), Attempts: attempt, LatencyMS: time.Since(t0).Milliseconds(), Service: wellKnownService(port), Confidence: 0.1}
		}
		buf, readErr, err := s.exchangeUDP(ctx, conn, port, timeout)
		if ctx.Err() != nil && len(buf) == 0 {
			return nil
		}
		if err != nil {
			if attempt < maxAttempts && shouldRetry(err) {
				continue
			}
			return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: classifyTCPError(err), Error: cleanError(err.Error()), Attempts: attempt, LatencyMS: time.Since(t0).Milliseconds(), Service: wellKnownService(port), Confidence: 0.1}
		}
		if len(buf) > 0 {
			banner := cleanPrintable(buf)
			service, protocol := classifyBanner(port, banner)
			if service == "" {
				service = wellKnownService(port)
			}
			if protocol == "" {
				protocol = "udp"
			}
			return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: StateOpen, Service: service, Protocol: protocol, Banner: banner, Attempts: attempt, LatencyMS: time.Since(t0).Milliseconds(), ServiceVersion: serviceVersionFor(service, banner), Confidence: 0.85}
		}
		if readErr != nil {
			if classifyTCPError(readErr) == StateClosed {
				return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: StateClosed, Error: cleanError(readErr.Error()), Attempts: attempt, LatencyMS: time.Since(t0).Milliseconds(), Service: wellKnownService(port), Confidence: 0.9}
			}
			if errors.Is(readErr, context.DeadlineExceeded) || isTimeout(readErr) {
				return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: StateOpenFiltered, Error: "no UDP response", Attempts: attempt, LatencyMS: time.Since(t0).Milliseconds(), Service: wellKnownService(port), Protocol: "udp", Confidence: 0.25}
			}
			return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: StateFiltered, Error: cleanError(readErr.Error()), Attempts: attempt, LatencyMS: time.Since(t0).Milliseconds(), Service: wellKnownService(port), Confidence: 0.2}
		}
	}
	return &Result{Target: input, IP: ip, Port: port, Transport: "udp", State: StateOpenFiltered, Service: wellKnownService(port), Protocol: "udp"}
}

func (s *Scanner) exchangeUDP(ctx context.Context, conn net.Conn, port int, timeout time.Duration) (response []byte, readErr, writeErr error) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(udpProbePayload(port)); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, s.cfg.UDPReadMaxBytes)
	n, err := conn.Read(buf)
	return buf[:n], err, nil
}

func dialUDPWithCtx(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return d.DialContext(dctx, "udp", addr)
}

func isTimeout(err error) bool {
	var ne net.Error
	return err != nil && errors.As(err, &ne) && ne.Timeout()
}

func udpProbePayload(port int) []byte {
	switch port {
	case 53:
		// DNS query for the root NS RR. It has no side effects and is useful
		// for distinguishing a live DNS listener from silent UDP filtering.
		return []byte{0x42, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x02}
	case 123:
		p := make([]byte, 48)
		p[0] = 0x1b // NTP client, version 3.
		return p
	case 11211:
		return []byte("version\r\n")
	case 6379:
		return []byte("*1\r\n$4\r\nPING\r\n")
	default:
		return []byte{}
	}
}

// dialWithCtx wraps net.Dialer.DialContext with the requested timeout.
func dialWithCtx(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return d.DialContext(dctx, "tcp", addr)
}

// shouldRetry returns true for errors that may be transient: timeout, reset by
// peer, EOF mid-handshake. Refused / unreachable responses are deterministic
// "closed" signals and are not retried.
func shouldRetry(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := err.Error()
	if strings.Contains(msg, "reset") || strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "broken pipe") || strings.Contains(msg, "forcibly closed") {
		return true
	}
	return false
}

// grabBanner reads up to maxBytes from conn within timeout; returns the
// printable-cleaned string. A silent service returns "".
func grabBanner(conn net.Conn, timeout time.Duration, maxBytes int) string {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)
	buf := make([]byte, maxBytes)
	n, err := br.Read(buf)
	if n <= 0 {
		_ = err // ignore — no banner is fine
		return ""
	}
	return cleanPrintable(buf[:n])
}

// cleanPrintable replaces non-printable bytes with '.' and trims surrounding
// whitespace, returning a single-line string suitable for logging.
func cleanPrintable(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		switch {
		case c == '\r' || c == '\n' || c == '\t':
			sb.WriteByte(' ')
		case c >= 32 && c < 127:
			sb.WriteByte(c)
		default:
			// Keep multi-byte UTF-8 only when we can decode safely; otherwise '.'
			if unicode.IsPrint(rune(c)) {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
	}
	return strings.TrimSpace(strings.Join(strings.Fields(sb.String()), " "))
}

// resolvePorts merges Config.Ports / PortPreset / PortRange into a single
// deduped, sorted []int.
func (s *Scanner) resolvePorts() ([]int, error) {
	seen := map[int]struct{}{}
	add := func(p int) {
		if p >= 1 && p <= 65535 {
			seen[p] = struct{}{}
		}
	}
	for _, p := range s.cfg.Ports {
		add(p)
	}
	if s.cfg.PortRange != "" {
		ps, err := ParseRange(s.cfg.PortRange)
		if err != nil {
			return nil, fmt.Errorf("portscan: invalid port range %q: %w", s.cfg.PortRange, err)
		}
		for _, p := range ps {
			add(p)
		}
	}
	if len(seen) == 0 {
		switch strings.ToLower(strings.TrimSpace(s.cfg.PortPreset)) {
		case "", "top100":
			for _, p := range parsePortFile(defaultTop100) {
				add(p)
			}
		case "top1000":
			for _, p := range parsePortFile(defaultTop1000) {
				add(p)
			}
		case "web", "web100":
			for _, p := range webPortPreset {
				add(p)
			}
		case "services", "service":
			for _, p := range servicePortPreset {
				add(p)
			}
		case "all":
			for p := 1; p <= 65535; p++ {
				add(p)
			}
		default:
			return nil, fmt.Errorf("portscan: unknown port preset %q (want top100|top1000|web|services|all)", s.cfg.PortPreset)
		}
	}
	if s.cfg.ExcludePortRange != "" {
		ps, err := ParseRange(s.cfg.ExcludePortRange)
		if err != nil {
			return nil, fmt.Errorf("portscan: invalid exclude_port_range %q: %w", s.cfg.ExcludePortRange, err)
		}
		for _, p := range ps {
			delete(seen, p)
		}
	}
	for _, p := range s.cfg.ExcludePorts {
		delete(seen, p)
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// ParseRange parses a textual port spec like "80,443,8000-8100,9200" into
// a deduped, sorted []int. Empty parts are ignored. Public so callers can
// validate user input before constructing a Config.
func ParseRange(spec string) ([]int, error) {
	seen := map[int]struct{}{}
	for _, raw := range strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	}) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if i := strings.Index(raw, "-"); i >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(raw[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(raw[i+1:]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid range %q", raw)
			}
			for p := lo; p <= hi; p++ {
				seen[p] = struct{}{}
			}
		} else {
			p, err := strconv.Atoi(raw)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", raw)
			}
			seen[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// parsePortFile reads a "one port per line" embedded file into a slice.
// Comment lines starting with '#' and blanks are skipped.
func parsePortFile(raw []byte) []int {
	out := make([]int, 0, 1024)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := strconv.Atoi(line)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// splitHostExtraPort interprets "host" or "host:port" or "ip:port".
// Returns (hostOnly, optionalPort). Brackets around IPv6 are handled.
func splitHostExtraPort(s string) (string, int) {
	s = strings.TrimSpace(s)
	if s == "" {
		return s, 0
	}
	if !strings.Contains(s, "://") {
		if _, _, err := net.ParseCIDR(s); err == nil {
			return s, 0
		}
	}
	// Strip URL scheme and trailing path if user pasted a URL.
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return strings.Trim(s, "[]"), 0
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return host, 0
	}
	return host, p
}

// dedupTargets returns a lower-cased, trimmed, order-preserving deduped copy.
func dedupTargets(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		k := strings.ToLower(t)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, t)
	}
	return out
}
