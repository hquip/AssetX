package portscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ipPort struct {
	ip   string
	port int
}

type synDiscoveryResult struct {
	open       map[ipPort]struct{}
	closed     map[ipPort]struct{}
	unverified map[ipPort]struct{}
}

// Package-level hooks for unit testing.
var (
	hasRawSocketPrivilegeFunc = defaultHasRawSocketPrivilege
	synRunnerFunc             = runRawSYNScan
)

// defaultHasRawSocketPrivilege reports whether the current process can open
// raw sockets for SYN scanning (root or CAP_NET_RAW on Linux).
func defaultHasRawSocketPrivilege() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	if os.Geteuid() == 0 {
		return true
	}
	if runtime.GOOS != "linux" {
		return false
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	const capNetRawBit = 13 // CAP_NET_RAW
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexVal := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		mask, err := strconv.ParseUint(hexVal, 16, 64)
		if err != nil {
			return false
		}
		return (mask & (1 << capNetRawBit)) != 0
	}
	return false
}

func hasTCPProtocol(protocols []string) bool {
	for _, p := range protocols {
		if p == "tcp" {
			return true
		}
	}
	return false
}

// shouldAttemptSYN decides whether to use Naabu SYN discovery for TCP ports.
// When it returns false with a non-empty reason, the caller falls back to TCP
// connect scanning and records the reason on ScanReport.FallbackReason.
func (s *Scanner) shouldAttemptSYN(protocols []string) (bool, string) {
	if !hasTCPProtocol(protocols) {
		return false, ""
	}
	if s.cfg.ScanType == ScanTypeConnect {
		return false, ""
	}
	if !hasRawSocketPrivilegeFunc() {
		return false, "no raw-socket privileges (need root or CAP_NET_RAW); fell back to TCP connect"
	}
	return true, ""
}

// compactPortSpec formats a list of ports into a compact range specification
// accepted by naabu -p (e.g. "22,80,443,8000-8100" or "1-65535").
func compactPortSpec(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	sorted := make([]int, len(ports))
	copy(sorted, ports)
	sort.Ints(sorted)

	var parts []string
	start := sorted[0]
	prev := sorted[0]
	for _, p := range sorted[1:] {
		if p == prev {
			continue
		}
		if p == prev+1 {
			prev = p
			continue
		}
		parts = append(parts, formatPortSpan(start, prev))
		start = p
		prev = p
	}
	parts = append(parts, formatPortSpan(start, prev))
	return strings.Join(parts, ",")
}

func formatPortSpan(start, end int) string {
	if start == end {
		return strconv.Itoa(start)
	}
	return strconv.Itoa(start) + "-" + strconv.Itoa(end)
}

func (s *Scanner) runSYNDiscovery(ctx context.Context, hosts []*scanHost, ports []int, onOpen func(ip string, port int)) (synDiscoveryResult, error) {
	ipSet := make(map[string]struct{}, len(hosts))
	ips := make([]string, 0, len(hosts))
	portSet := make(map[int]struct{}, len(ports))
	allPorts := make([]int, 0, len(ports))
	for _, p := range ports {
		if _, ok := portSet[p]; !ok {
			portSet[p] = struct{}{}
			allPorts = append(allPorts, p)
		}
	}
	for _, h := range hosts {
		if _, ok := ipSet[h.ip]; !ok {
			ipSet[h.ip] = struct{}{}
			ips = append(ips, h.ip)
		}
		for _, t := range h.targets {
			if t.extraPort > 0 {
				if _, ok := portSet[t.extraPort]; !ok {
					portSet[t.extraPort] = struct{}{}
					allPorts = append(allPorts, t.extraPort)
				}
			}
		}
	}
	return synRunnerFunc(ctx, ips, allPorts, s.cfg.SynRate, onOpen)
}

type naabuJSONLine struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

func runNaabuBinary(ctx context.Context, naabuPath string, ips []string, portSpec string, rate int, retries int) (map[ipPort]struct{}, error) {
	tmpFile, err := os.CreateTemp("", "ghost-naabu-targets-*.txt")
	if err != nil {
		return nil, fmt.Errorf("create naabu targets file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	for _, ip := range ips {
		if _, err := fmt.Fprintln(tmpFile, ip); err != nil {
			tmpFile.Close()
			return nil, fmt.Errorf("write naabu targets file: %w", err)
		}
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close naabu targets file: %w", err)
	}

	args := []string{
		"-s", "s",
		"-json",
		"-silent",
		"-no-color",
		"-l", tmpPath,
		"-p", portSpec,
	}
	if rate > 0 {
		args = append(args, "-rate", strconv.Itoa(rate))
	}
	if retries > 0 {
		args = append(args, "-retries", strconv.Itoa(retries))
	}

	cmd := exec.CommandContext(ctx, naabuPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errMsg := strings.TrimSpace(stderr.String())
		if len(errMsg) > 200 {
			errMsg = errMsg[:200]
		}
		if errMsg != "" {
			return nil, fmt.Errorf("naabu syn scan failed: %w (%s)", err, errMsg)
		}
		return nil, fmt.Errorf("naabu syn scan failed: %w", err)
	}

	discovered := make(map[ipPort]struct{})
	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec naabuJSONLine
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		ip := strings.TrimSpace(rec.IP)
		if ip == "" {
			ip = strings.TrimSpace(rec.Host)
		}
		if ip == "" || rec.Port <= 0 || rec.Port > 65535 {
			continue
		}
		discovered[ipPort{ip: ip, port: rec.Port}] = struct{}{}
	}
	return discovered, nil
}

func (s *Scanner) runSYNConfirmReport(
	ctx context.Context,
	hosts []*scanHost,
	ports []int,
	protocols []string,
	total, skipped int,
	started time.Time,
	startedAt time.Time,
	synRes synDiscoveryResult,
	preConfirmed map[string]*Result,
	progress ReportProgressFunc,
) (*ScanReport, error) {
	report := &ScanReport{
		StartedAt: started,
		Results:   append([]*Result(nil), s.cfg.ResumeResults...),
		Stats:     ScanStats{Total: total + skipped, Skipped: skipped},
		ScanType:  ScanTypeSYN,
	}
	for _, result := range s.cfg.ResumeResults {
		incrementStats(&report.Stats, result)
	}
	for _, r := range preConfirmed {
		if r == nil {
			continue
		}
		report.Results = append(report.Results, r)
		report.Stats.Completed++
		incrementStats(&report.Stats, r)
	}

	var confirmJobs []scanJob
	var verifyJobs []scanJob
	synClosedCount := 0
	for _, h := range hosts {
		for _, t := range h.targets {
			targetPorts := ports
			if t.extraPort > 0 {
				targetPorts = append(append([]int(nil), ports...), t.extraPort)
			}
			for _, proto := range protocols {
				for _, p := range targetPorts {
					if _, done := h.resume[scanPort{port: p, transport: proto}]; done {
						continue
					}
					job := scanJob{
						input:     t.input,
						host:      t.host,
						ip:        h.ip,
						port:      p,
						transport: proto,
						address:   h,
					}
					if proto == "tcp" {
						streamKey := t.input + "|" + h.ip + "|" + strconv.Itoa(p)
						if _, already := preConfirmed[streamKey]; already {
							continue
						}
						key := ipPort{ip: h.ip, port: p}
						if _, found := synRes.open[key]; found {
							// Phase 1: immediately confirm SYN-discovered open ports.
							confirmJobs = append(confirmJobs, job)
							continue
						}
						if _, isClosed := synRes.closed[key]; isClosed {
							// Verified closed by TCP RST during SYN pass.
							synClosedCount++
							if s.cfg.IncludeNonOpen {
								res := &Result{
									Target:    t.input,
									IP:        h.ip,
									Port:      p,
									Transport: "tcp",
									State:     StateClosed,
								}
								report.Results = append(report.Results, res)
								if progress != nil {
									progress(ProgressEvent{
										Done:   report.Stats.Completed + synClosedCount,
										Total:  report.Stats.Total,
										Result: res,
										Stats:  report.Stats,
									})
								}
							}
							continue
						}
						// No reply during SYN pass (silent or dropped): must be verified
						// in Phase 2 using TCP connect with PR #1's defaults.
						verifyJobs = append(verifyJobs, job)
						continue
					}
					verifyJobs = append(verifyJobs, job)
				}
			}
		}
	}

	// Interleave verifyJobs round-robin across hosts so one slow host cannot
	// starve verification of other hosts.
	if len(hosts) > 1 && len(verifyJobs) > 1 {
		byHost := make([][]scanJob, len(hosts))
		hostIdx := make(map[*scanHost]int, len(hosts))
		for i, h := range hosts {
			hostIdx[h] = i
		}
		for _, j := range verifyJobs {
			i := hostIdx[j.address]
			byHost[i] = append(byHost[i], j)
		}
		interleaved := make([]scanJob, 0, len(verifyJobs))
		for offset := 0; len(interleaved) < len(verifyJobs); offset++ {
			for _, list := range byHost {
				if offset < len(list) {
					interleaved = append(interleaved, list[offset])
				}
			}
		}
		verifyJobs = interleaved
	}

	report.Stats.Completed += synClosedCount
	report.Stats.Closed += synClosedCount
	if progress != nil && len(confirmJobs) == 0 && len(verifyJobs) == 0 {
		progress(ProgressEvent{
			Done:  report.Stats.Completed + report.Stats.Skipped,
			Total: report.Stats.Total,
			Stats: report.Stats,
		})
	}

	runJobBatch := func(jobs []scanJob, usePerHostGate bool) {
		if len(jobs) == 0 {
			return
		}
		resultsCh := make(chan *Result, 64)
		workerCount := s.cfg.MaxConcurrency
		if workerCount > len(jobs) {
			workerCount = len(jobs)
		}
		if workerCount < 1 {
			workerCount = 1
		}
		jobCh := make(chan scanJob, workerCount*2)
		go func() {
			defer close(jobCh)
			for _, j := range jobs {
				select {
				case jobCh <- j:
				case <-ctx.Done():
					return
				}
			}
		}()

		adaptive := newAdaptiveGate(s.cfg)
		hostSems := make(map[*scanHost]chan struct{}, len(hosts))
		if usePerHostGate && s.cfg.PerHostConcurrency > 0 {
			for _, h := range hosts {
				hostSems[h] = make(chan struct{}, s.cfg.PerHostConcurrency)
			}
		}
		var wg sync.WaitGroup
		for i := 0; i < workerCount; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					if ctx.Err() != nil {
						return
					}
					var hsem chan struct{}
					if usePerHostGate {
						if !adaptive.acquire(ctx) {
							return
						}
						hsem = hostSems[j.address]
						if hsem != nil {
							select {
							case hsem <- struct{}{}:
							case <-ctx.Done():
								adaptive.release()
								return
							}
						}
					}
					var res *Result
					if j.transport == "udp" {
						res = s.probeUDP(ctx, j.input, j.host, j.ip, j.port)
					} else {
						res = s.probeTCP(ctx, j.input, j.host, j.ip, j.port)
					}
					if usePerHostGate {
						if hsem != nil {
							<-hsem
						}
						if res != nil {
							adaptive.feedback(res)
						}
						adaptive.release()
					}
					if res == nil || (ctx.Err() != nil && res.State != StateOpen) {
						return
					}
					if res.State == StateOpen {
						resultsCh <- res
						continue
					}
					select {
					case resultsCh <- res:
					case <-ctx.Done():
						return
					}
				}
			}()
		}
		go func() {
			wg.Wait()
			close(resultsCh)
		}()

		for r := range resultsCh {
			if r == nil {
				continue
			}
			report.Results = append(report.Results, r)
			report.Stats.Completed++
			incrementStats(&report.Stats, r)
			elapsed := time.Since(startedAt).Seconds()
			if elapsed > 0 {
				report.Stats.AverageRate = float64(report.Stats.Completed) / elapsed
			}
			if progress != nil {
				progress(ProgressEvent{
					Done:   report.Stats.Completed + report.Stats.Skipped,
					Total:  report.Stats.Total,
					Result: r,
					Stats:  report.Stats,
					Rate:   report.Stats.AverageRate,
				})
			}
		}
	}

	// Phase 1: confirm SYN-discovered open ports immediately so fast results stream first.
	runJobBatch(confirmJobs, false)
	if len(verifyJobs) > 0 {
		phase1Ports := make([]int, 0, len(confirmJobs))
		var canaryIP string
		var canaryPort int
		for _, r := range report.Results {
			if r != nil && r.State == StateOpen {
				phase1Ports = append(phase1Ports, r.Port)
				if canaryPort == 0 && r.IP != "" && r.Port > 0 {
					canaryIP = r.IP
					canaryPort = r.Port
				}
			}
		}
		sort.Ints(phase1Ports)
		fmt.Fprintf(os.Stderr, "[portscan] phase 1 (SYN) finished in %.2fs: %d open port(s) %v; verifying %d unverified port(s)...\n",
			time.Since(startedAt).Seconds(), len(phase1Ports), phase1Ports, len(verifyJobs))
		// Ensure outbound TCP connections are healthy before Phase 2 starts
		// (prevents Phase 2 from probing low ports into a lingering egress drop window).
		if canaryPort > 0 {
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) && ctx.Err() == nil {
				d := net.Dialer{Timeout: 1500 * time.Millisecond}
				c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(canaryIP, strconv.Itoa(canaryPort)))
				if err == nil {
					_ = c.Close()
					break
				}
				select {
				case <-time.After(3 * time.Second):
				case <-ctx.Done():
				}
			}
		}
	}
	// Phase 2: verify every silent/unverified port with slow TCP connect (PR #1 defaults).
	runJobBatch(verifyJobs, true)
	if ctx.Err() != nil {
		report.Incomplete = true
	}

	if elapsed := time.Since(startedAt).Seconds(); elapsed > 0 {
		report.Stats.AverageRate = float64(report.Stats.Completed) / elapsed
	}
	if progress != nil && synClosedCount > 0 && len(confirmJobs) == 0 {
		progress(ProgressEvent{
			Done:  report.Stats.Completed + report.Stats.Skipped,
			Total: report.Stats.Total,
			Stats: report.Stats,
			Rate:  report.Stats.AverageRate,
		})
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
