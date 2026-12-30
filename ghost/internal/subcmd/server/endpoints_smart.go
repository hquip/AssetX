// Smart import + automatic recon orchestration.
//
// POST /api/import_smart  (multipart/form-data)
//
//	file        — required. .xlsx or .txt/.csv (one target per line/cell).
//	active      — "1"/"true" to enable active modules (subbrute / portscan / httpx / webmeta).
//	concurrency — int, runner concurrency.
//	timeout_sec — int, runner per-target timeout.
//	proxy       — string, optional.
//
// The handler classifies every target into one of {ip, ipcidr, url, domain, subdomain, company},
// then schedules a single async run that reuses the existing runEntry / progress / result
// pipeline. Active stages (subbrute → httpx → webmeta, portscan → httpx) only execute when
// `active=1`; otherwise we just run the passive sources via runner.Runner.
package server

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/portscan"
	"github.com/hquip/agent_ai/pkg/active/subdomain"
	"github.com/hquip/agent_ai/pkg/active/webmeta"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/importers"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/runner"
)

// smartTargetClass enumerates the categories we orchestrate on.
type smartTargetClass string

const (
	classIP      smartTargetClass = "ip"
	classCIDR    smartTargetClass = "cidr"
	classURL     smartTargetClass = "url"
	classRoot    smartTargetClass = "domain" // eTLD+1
	classSub     smartTargetClass = "subdomain"
	classCorp    smartTargetClass = "company"
	classICP     smartTargetClass = "icp" // ICP 备案号（如 京ICP备10046444号）
	classIPRange smartTargetClass = "ip_range"
	classUnkown  smartTargetClass = "unknown"
)

// parseIPRange parses "A.B.C.D-E.F.G.H" or shorthand "A.B.C.D-N" (N = last octet
// in the same /24) and returns the inclusive list of IPv4 addresses. It caps
// the expansion at maxIPRangeExpand to keep planning bounded; oversized ranges
// return nil and should be reported as unknown by the caller.
func parseIPRange(s string) []string {
	s = strings.TrimSpace(s)
	// Strip whitespace around the dash (some exports add spaces).
	s = strings.ReplaceAll(s, " ", "")
	idx := strings.Index(s, "-")
	if idx <= 0 || idx == len(s)-1 {
		return nil
	}
	left := s[:idx]
	right := s[idx+1:]
	startIP := net.ParseIP(left).To4()
	if startIP == nil {
		return nil
	}
	var endIP net.IP
	if rightIP := net.ParseIP(right); rightIP != nil {
		endIP = rightIP.To4()
	} else if onlyDigits(right) {
		// Shorthand "A.B.C.D-N": replace last octet.
		parts := strings.Split(left, ".")
		if len(parts) != 4 {
			return nil
		}
		parts[3] = right
		endIP = net.ParseIP(strings.Join(parts, ".")).To4()
	}
	if endIP == nil {
		return nil
	}
	startN := ipv4ToUint32(startIP)
	endN := ipv4ToUint32(endIP)
	if endN < startN {
		startN, endN = endN, startN
	}
	if endN-startN+1 > maxIPRangeExpand {
		return nil
	}
	out := make([]string, 0, endN-startN+1)
	for v := startN; v <= endN; v++ {
		out = append(out, uint32ToIPv4(v).String())
		if v == endN { // guard against uint32 wrap (endN == math.MaxUint32)
			break
		}
	}
	return out
}

const maxIPRangeExpand uint32 = 4096

func onlyDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func ipv4ToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func uint32ToIPv4(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
}

// smartBuckets groups raw file inputs by classification.
type smartBuckets struct {
	IPs        []string // single IPs
	CIDRs      []string
	URLs       []string
	Roots      []string // already-root domains
	Subs       []string // hostnames whose eTLD+1 differs from themselves
	Companies  []string
	ICPs       []string // ICP 备案号（一级：反查根域名后再进子域名流程）
	Unknown    []string
	OrderTotal int // total raw count post-dedup (for stats)
}

// classifyOne categorises a single trimmed target string.
func classifyOne(raw string) (smartTargetClass, string) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return classUnkown, ""
	}
	// IP range: "A.B.C.D-E.F.G.H" or shorthand "A.B.C.D-N" (last octet)
	if ips := parseIPRange(t); len(ips) > 0 {
		// Returned as classIPRange — classifyAll expands it into the IPs bucket.
		return classIPRange, t
	}
	// CIDR
	if _, _, err := net.ParseCIDR(t); err == nil {
		return classCIDR, t
	}
	// IP
	if net.ParseIP(t) != nil {
		return classIP, t
	}
	// URL with scheme
	if strings.Contains(t, "://") {
		if u, err := neturl.Parse(t); err == nil && u.Host != "" {
			return classURL, t
		}
	}
	// Bare host:port → treat as URL
	if strings.Contains(t, ":") && !strings.Contains(t, " ") {
		if h, _, err := net.SplitHostPort(t); err == nil {
			if net.ParseIP(h) != nil {
				return classURL, "http://" + t
			}
			if isLikelyDomain(h) {
				return classURL, "http://" + t
			}
		}
	}
	// ICP 备案号：必含大写 ICP 且含"备"或"证"（京ICP备10046444号 / 沪ICP证xxx）。
	// 放在 CJK/公司名判定之前，否则含中文的备案号会被 hasCJK 误判成公司名。
	if isICPBeian(t) {
		return classICP, t
	}
	// CJK / spaces / company suffix → company name
	if hasCJK(t) || hasCompanyKeyword(t) {
		return classCorp, t
	}
	// Looks like a domain
	if isLikelyDomain(t) {
		host := strings.ToLower(strings.TrimSuffix(t, "."))
		root := core.RootDomain(host)
		if root != "" && root == host {
			return classRoot, host
		}
		return classSub, host
	}
	return classUnkown, t
}

func isLikelyDomain(s string) bool {
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_':
		default:
			return false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	last := parts[len(parts)-1]
	if len(last) < 2 {
		return false
	}
	return true
}

// isICPBeian 判断是否为 ICP 备案号。强特征：必含大写 "ICP"，且含 "备" 或 "证"。
// 例：京ICP备10046444号、沪ICP证050218号。公司名不含 "ICP"，不会被误判。
func isICPBeian(s string) bool {
	if !strings.Contains(strings.ToUpper(s), "ICP") {
		return false
	}
	return strings.Contains(s, "备") || strings.Contains(s, "证")
}

func hasCJK(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

func hasCompanyKeyword(s string) bool {
	lower := strings.ToLower(s)
	keywords := []string{"co., ltd", "co.,ltd", "inc.", "inc ", "llc", "ltd.", "corp", "company", "group"}
	for _, k := range keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

// readSmartFile dispatches by extension and returns a flat list of raw target strings.
// Supports .xlsx (any sheet, every non-empty cell), .csv, .txt (one per line).
func readSmartFile(path string) ([]string, error) {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".xlsx":
		rows, err := importers.ReadXLSXRows(path)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(rows)*2)
		for _, r := range rows {
			for _, v := range r {
				v = strings.TrimSpace(v)
				if v != "" {
					out = append(out, v)
				}
			}
		}
		return out, nil
	case ".csv":
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		rd := csv.NewReader(f)
		rd.FieldsPerRecord = -1
		rd.LazyQuotes = true
		out := []string{}
		for {
			rec, err := rd.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			for _, v := range rec {
				v = strings.TrimSpace(v)
				if v != "" {
					out = append(out, v)
				}
			}
		}
		return out, nil
	default:
		// .txt and anything else: treat as line-delimited.
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		lines := strings.FieldsFunc(string(b), func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '\t'
		})
		out := make([]string, 0, len(lines))
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l != "" {
				out = append(out, l)
			}
		}
		return out, nil
	}
}

// classifyAll dedupes and buckets every raw input string.
func classifyAll(raws []string) smartBuckets {
	seen := map[string]struct{}{}
	var bk smartBuckets
	for _, raw := range raws {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		key := strings.ToLower(t)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		bk.OrderTotal++
		cls, norm := classifyOne(t)
		switch cls {
		case classIP:
			bk.IPs = append(bk.IPs, norm)
		case classIPRange:
			// Expand "A-B" into individual IPs; record under IPs bucket so the
			// portscan / httpx stages see them as ordinary single hosts. Falls
			// back to CIDR (unlikely) or unknown if expansion failed.
			expanded := parseIPRange(norm)
			if len(expanded) == 0 {
				bk.Unknown = append(bk.Unknown, norm)
			} else {
				for _, ip := range expanded {
					ipKey := strings.ToLower(ip)
					if _, dup := seen[ipKey]; dup {
						continue
					}
					seen[ipKey] = struct{}{}
					bk.IPs = append(bk.IPs, ip)
				}
			}
		case classCIDR:
			bk.CIDRs = append(bk.CIDRs, norm)
		case classURL:
			bk.URLs = append(bk.URLs, norm)
		case classRoot:
			bk.Roots = append(bk.Roots, norm)
		case classSub:
			bk.Subs = append(bk.Subs, norm)
		case classCorp:
			bk.Companies = append(bk.Companies, norm)
		case classICP:
			bk.ICPs = append(bk.ICPs, norm)
		default:
			bk.Unknown = append(bk.Unknown, norm)
		}
	}
	sort.Strings(bk.IPs)
	sort.Strings(bk.CIDRs)
	sort.Strings(bk.URLs)
	sort.Strings(bk.Roots)
	sort.Strings(bk.Subs)
	sort.Strings(bk.Companies)
	sort.Strings(bk.ICPs)
	return bk
}

// handleImportSmart parses the uploaded file, classifies its targets, and asynchronously
// orchestrates passive + active reconnaissance.
func (s *server) handleImportSmart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeError(w, 400, "parse multipart: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, 400, "missing file: "+err.Error())
		return
	}
	defer file.Close()

	tmp, err := os.CreateTemp("", "smart-*"+filepath.Ext(header.Filename))
	if err != nil {
		writeError(w, 500, "tempfile: "+err.Error())
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, file); err != nil {
		writeError(w, 500, "save: "+err.Error())
		return
	}
	tmp.Close()

	raws, err := readSmartFile(tmp.Name())
	if err != nil {
		writeError(w, 400, "read file: "+err.Error())
		return
	}
	bk := classifyAll(raws)
	if bk.OrderTotal == 0 {
		writeError(w, 400, "no targets found in file")
		return
	}

	active := boolForm(r.FormValue("active"))
	proxy := r.FormValue("proxy")
	conc := atoiForm(r.FormValue("concurrency"))
	timeoutSec := atoiForm(r.FormValue("timeout_sec"))
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	srcTimeout := atoiForm(r.FormValue("src_timeout"))
	perSrcMax := atoiForm(r.FormValue("max_assets"))

	// Passive runner: empty EnabledSources lets buildRunnerConfig fall back to the
	// server's configured default list. Company names use a dedicated first-stage
	// runner (aiqicha + tianyancha_public), then discovered roots enter this runner.
	rcfg := s.buildRunnerConfig(nil, timeoutSec)
	if conc > 0 {
		rcfg.MaxConcurrency = conc
	}
	if proxy != "" {
		rcfg.Proxy = proxy
	}
	rcfg.Active = active
	rcfg.PerSourceMax = perSrcMax
	rcfg.PerSourceTimeout = srcTimeout

	// Single runEntry covers the whole orchestration; UI polls /api/progress as usual.
	displayTarget := fmt.Sprintf("smart:%s (ip=%d cidr=%d url=%d root=%d sub=%d corp=%d icp=%d)",
		header.Filename, len(bk.IPs), len(bk.CIDRs), len(bk.URLs),
		len(bk.Roots), len(bk.Subs), len(bk.Companies), len(bk.ICPs))

	plannedTotal := smartPlannedSteps(bk, active)
	entry := &runEntry{
		ID:          randomID(),
		Target:      displayTarget,
		Sources:     []string{"smart_import"},
		When:        time.Now().UTC(),
		Status:      "running",
		StartedAt:   time.Now().UTC(),
		Total:       plannedTotal,
		TargetTotal: bk.OrderTotal,
		TargetIdx:   0,
	}
	s.store.put(entry)

	rcfg.OnEvent = func(ev runner.SourceEvent) {
		entry.appendEvent(ev)
	}

	go runSmartOrchestration(s, entry, bk, rcfg, active, conc, timeoutSec)

	writeJSON(w, 202, map[string]any{
		"id":     entry.ID,
		"target": entry.Target,
		"total":  entry.Total,
		"status": entry.Status,
		"buckets": map[string]int{
			"ips":       len(bk.IPs),
			"cidrs":     len(bk.CIDRs),
			"urls":      len(bk.URLs),
			"roots":     len(bk.Roots),
			"subs":      len(bk.Subs),
			"companies": len(bk.Companies),
			"icps":      len(bk.ICPs),
			"unknown":   len(bk.Unknown),
		},
	})
}

// smartPlannedSteps gives a coarse total used by the dashboard progress bar.
// Not exact: every passive call counts as N enabled sources, and active stages
// each count as 1 step. Matches what `OnEvent` will emit.
func smartPlannedSteps(bk smartBuckets, active bool) int {
	steps := 0
	// passive: each company / root / ip / url that we feed to runner.Runner emits
	// approximately one start/done pair per accepting source. Without inspecting
	// `accepts`, we treat every passive target as one progress unit.
	steps += len(bk.Companies)
	steps += len(bk.ICPs)
	steps += len(bk.Roots)
	steps += len(bk.Subs)
	steps += len(bk.URLs)
	steps += len(bk.IPs)
	if active {
		// subbrute per root + httpx batch + webmeta batch + portscan batch
		steps += len(bk.Roots)
		steps += 3
	}
	if steps == 0 {
		steps = 1
	}
	return steps
}

// runSmartOrchestration is the goroutine body that walks the recon DAG.
//
//	companies → aiqicha+tianyancha_public → dedup → roots
//	roots     → subbrute → hosts
//	roots+subs+urls → httpx → alive URLs
//	alive URLs → webmeta
//	IPs/CIDRs → portscan → live IP:port → httpx
//
// Each stage feeds runner.SourceEvent into the entry so the dashboard's progress
// panel works unchanged.
func runSmartOrchestration(s *server, entry *runEntry, bk smartBuckets, rcfg *runner.Config, active bool, conc, timeoutSec int) {
	defer func() {
		if rec := recover(); rec != nil {
			entry.mu.Lock()
			entry.Status = "error"
			entry.ErrMsg = fmt.Sprintf("panic: %v", rec)
			entry.FinishedAt = time.Now().UTC()
			entry.mu.Unlock()
		}
	}()

	totalBudget := time.Duration(timeoutSec) * time.Second * time.Duration(maxIntS(bk.OrderTotal, 1))
	if totalBudget < 5*time.Minute {
		totalBudget = 5 * time.Minute
	}
	if totalBudget > 6*time.Hour {
		totalBudget = 6 * time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), totalBudget)
	ctx = netx.WithConfig(ctx, netx.Config{Proxy: rcfg.Proxy, NoProxy: rcfg.NoProxy, DNSServers: rcfg.DNSServers})
	defer cancel()
	installRunCancel(entry, cancel)
	defer func() {
		entry.mu.Lock()
		entry.cancel = nil
		entry.mu.Unlock()
	}()

	emit := func(name, target, phase string, count int, dur time.Duration, errMsg string) {
		entry.appendEvent(runner.SourceEvent{
			Source: name + "[" + target + "]", Phase: phase,
			Count: count, Dur: dur, Err: errMsg,
		})
	}

	runSources := freshRunSources()
	rr := runner.NewRunner(rcfg, runSources)
	companyRR := runner.NewRunner(companyStageRunnerConfig(rcfg), runSources)
	icpRR := runner.NewRunner(icpStageRunnerConfig(rcfg), runSources)
	var rawAll []*models.Asset

	roots := append([]string(nil), bk.Roots...)
	rootSet := stringSet(roots)

	// 0) 备案号 → 备案域名（icplishi 优先）→ 根域名并入后续子域名流程。
	//    这是"备案号 → 根域名 → 子域名"链的第一级，与公司名那级平行。
	for _, icp := range bk.ICPs {
		if ctx.Err() != nil {
			break
		}
		setCurrent(entry, icp)
		emit("smart-icp", icp, "start", 0, 0, "")
		t0 := time.Now()
		assets, err := icpRR.Run(ctx, icp)
		dur := time.Since(t0)
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		deduped := dedupPreserveAssets(assets)
		emit("smart-icp", icp, "done", len(deduped), dur, errStr)
		rawAll = append(rawAll, deduped...)
		for _, a := range deduped {
			if a == nil {
				continue
			}
			d := strings.ToLower(strings.TrimSpace(a.Domain))
			if d == "" {
				d = strings.ToLower(strings.TrimSpace(a.Host))
			}
			if d == "" {
				continue
			}
			if root := core.RootDomain(d); root != "" {
				if _, ok := rootSet[root]; !ok {
					rootSet[root] = struct{}{}
					roots = append(roots, root)
				}
			}
		}
	}

	// 1) Companies → enterprise sources → dedup → roots for follow-up subdomain discovery.
	for _, corp := range bk.Companies {
		if ctx.Err() != nil {
			break
		}
		setCurrent(entry, corp)
		emit("smart-company", corp, "start", 0, 0, "")
		t0 := time.Now()
		assets, err := companyRR.Run(ctx, corp)
		dur := time.Since(t0)
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		// 跨源合并控股关系(aiqicha+tianyancha 对同一子公司)——与 bootstrap 路径
		// (runTargetWithCompanyBootstrap)保持一致；此前批量导入循环内联重跑公司源却漏了合并，
		// 导致批量场景下控股表无 equity_sources/multi_source 标签、比例不取最大。
		assets = mergeEquityAssets(assets)
		deduped := dedupPreserveAssets(assets)
		emit("smart-company", corp, "done", len(deduped), dur, errStr)
		rawAll = append(rawAll, deduped...)
		for _, a := range deduped {
			if a == nil {
				continue
			}
			d := strings.ToLower(strings.TrimSpace(a.Domain))
			if d == "" {
				d = strings.ToLower(strings.TrimSpace(a.Host))
			}
			if d == "" {
				continue
			}
			if root := core.RootDomain(d); root != "" {
				if _, ok := rootSet[root]; !ok {
					rootSet[root] = struct{}{}
					roots = append(roots, root)
				}
			}
		}
	}

	// 2) Subdomains/URLs from the file: also kick passive sources to enrich.
	hostInputs := stringSet(nil)
	for _, h := range bk.Subs {
		hostInputs[h] = struct{}{}
	}
	for _, u := range bk.URLs {
		if pu, err := neturl.Parse(u); err == nil && pu.Host != "" {
			hostInputs[strings.ToLower(pu.Hostname())] = struct{}{}
			if root := core.RootDomain(pu.Hostname()); root != "" {
				if _, ok := rootSet[root]; !ok {
					rootSet[root] = struct{}{}
					roots = append(roots, root)
				}
			}
		}
	}

	// 3) Roots → run passive sources, then optionally subbrute.
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		setCurrent(entry, root)
		emit("smart-passive", root, "start", 0, 0, "")
		t0 := time.Now()
		assets, err := rr.Run(ctx, root)
		dur := time.Since(t0)
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		emit("smart-passive", root, "done", len(assets), dur, errStr)
		rawAll = append(rawAll, assets...)
		// Pull subdomains discovered by passive sources into hostInputs.
		for _, a := range assets {
			if a == nil {
				continue
			}
			h := strings.ToLower(strings.TrimSpace(a.Host))
			if h == "" {
				h = strings.ToLower(strings.TrimSpace(a.Domain))
			}
			if h != "" && strings.Contains(h, ".") {
				hostInputs[h] = struct{}{}
			}
		}
		hostInputs[root] = struct{}{}

		if active {
			emit("subbrute", root, "start", 0, 0, "")
			ts := time.Now()
			brute := subdomain.New(subdomain.Config{
				Concurrency: clampConc(conc, 50, 500),
				Timeout:     time.Duration(maxIntS(timeoutSec, 30)) * time.Second,
				IncludeRoot: true,
			})
			res, berr := brute.Run(ctx, root, nil)
			errStr2 := ""
			if berr != nil {
				errStr2 = berr.Error()
			}
			emit("subbrute", root, "done", len(res), time.Since(ts), errStr2)
			for _, sub := range res {
				if sub == nil {
					continue
				}
				rawAll = append(rawAll, sub.ToAsset())
				if sub.Name != "" {
					hostInputs[strings.ToLower(sub.Name)] = struct{}{}
				}
			}
		}
	}

	// 4) IPs/CIDRs → also feed passive (otx/internetdb…) and active portscan.
	ipScanInputs := append([]string(nil), bk.IPs...)
	ipScanInputs = append(ipScanInputs, bk.CIDRs...)
	for _, ip := range bk.IPs {
		if ctx.Err() != nil {
			break
		}
		setCurrent(entry, ip)
		emit("smart-passive", ip, "start", 0, 0, "")
		t0 := time.Now()
		assets, err := rr.Run(ctx, ip)
		dur := time.Since(t0)
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		emit("smart-passive", ip, "done", len(assets), dur, errStr)
		rawAll = append(rawAll, assets...)
	}

	httpxInputs := stringSet(nil)
	for h := range hostInputs {
		httpxInputs[h] = struct{}{}
	}
	for _, u := range bk.URLs {
		httpxInputs[u] = struct{}{}
	}

	if active && len(ipScanInputs) > 0 {
		setCurrent(entry, "portscan")
		emit("portscan", "batch", "start", 0, 0, "")
		t0 := time.Now()
		sc := portscan.New(portscan.Config{
			PortPreset:          "top100",
			Protocol:            "tcp",
			Concurrency:         clampConc(conc, 50, 200),
			AdaptiveConcurrency: true,
			Timeout:             1500 * time.Millisecond,
			RetryTimeout:        1500 * time.Millisecond,
			BannerTimeout:       2 * time.Second,
			ServiceDetection:    true,
			OSFingerprint:       true,
		})
		res, perr := sc.Run(ctx, ipScanInputs, nil)
		errStr := ""
		if perr != nil {
			errStr = perr.Error()
		}
		emit("portscan", "batch", "done", len(res), time.Since(t0), errStr)
		for _, r := range res {
			if r == nil {
				continue
			}
			rawAll = append(rawAll, r.ToAsset())
			host := r.IP
			if host == "" {
				host = r.Target
			}
			httpxInputs[fmt.Sprintf("%s:%d", host, r.Port)] = struct{}{}
		}
	}

	// 5) httpx fan-out for everything we've collected.
	var aliveURLs []string
	if active && len(httpxInputs) > 0 {
		setCurrent(entry, "httpx")
		emit("httpx", "batch", "start", 0, 0, "")
		t0 := time.Now()
		pr := httpx.New(httpx.Config{
			Concurrency:     clampConc(conc, 30, 150),
			Timeout:         8 * time.Second,
			FollowRedirects: true,
			SchemesAuto:     true,
			FetchFavicon:    true,
			ResolveDNS:      true,
		})
		inputs := setToSlice(httpxInputs)
		results := pr.Run(ctx, inputs, nil)
		alive := 0
		for _, hr := range results {
			if hr == nil {
				continue
			}
			if u := httpResultAliveURL(hr); u != "" {
				alive++
				asset := hr.ToAsset()
				if hr.JSCandidate {
					asset.Tags = append(asset.Tags, "js-candidate")
				}
				rawAll = append(rawAll, asset)
				aliveURLs = append(aliveURLs, u)
			}
		}
		emit("httpx", "batch", "done", alive, time.Since(t0), "")
	}

	// 6) webmeta on alive URLs (active mode only — needs HTTP traffic).
	if active && len(aliveURLs) > 0 {
		setCurrent(entry, "webmeta")
		emit("webmeta", "batch", "start", 0, 0, "")
		t0 := time.Now()
		wmRes := webmeta.Collect(ctx, webmeta.Config{
			Targets:         aliveURLs,
			Concurrency:     clampConc(conc, 8, 32),
			Timeout:         8 * time.Second,
			FetchRobots:     true,
			FetchSitemap:    true,
			FollowRedirects: true,
			TryHTTPFallback: true,
			SkipTLSVerify:   true,
		})
		emit("webmeta", "batch", "done", wmRes.Stats.OK, time.Since(t0), "")
		// Persist webmeta findings as lightweight assets so they show up in the
		// table / dedup pipelines (titles, ICP, emails).
		for _, rep := range wmRes.Reports {
			if rep == nil {
				continue
			}
			a := models.NewAsset()
			a.URL = rep.FinalURL
			if a.URL == "" {
				a.URL = rep.URL
			}
			if pu, err := neturl.Parse(a.URL); err == nil {
				a.Host = pu.Hostname()
				a.Domain = pu.Hostname()
				a.Protocol = pu.Scheme
			}
			a.Title = rep.Title
			a.Server = rep.Server
			if len(rep.ICPNumbers) > 0 {
				a.ICP = rep.ICPNumbers[0]
			}
			a.Source = "webmeta"
			a.Tags = append(a.Tags, "smart-import")
			a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
			rawAll = append(rawAll, a)
		}
	}

	// Finalise: dedup, persist.
	dedupAssets := dedupPreserveAssets(rawAll)
	entry.mu.Lock()
	entry.RawAssets = rawAll
	entry.Assets = dedupAssets
	entry.FinishedAt = time.Now().UTC()
	if entry.Canceled {
		entry.Status = "canceled"
		entry.ErrMsg = "用户取消"
	} else if ctx.Err() != nil && ctx.Err() != context.Canceled {
		entry.Status = "done" // timeout still yields partial results
	} else {
		entry.Status = "done"
	}
	entry.TargetIdx = entry.TargetTotal
	entry.mu.Unlock()

	if s.dbReady {
		meta := map[string]any{
			"run_id":      entry.ID,
			"sources":     entry.Sources,
			"status":      entry.Status,
			"started_at":  entry.StartedAt,
			"finished_at": entry.FinishedAt,
			"smart": map[string]any{
				"ips": len(bk.IPs), "cidrs": len(bk.CIDRs), "urls": len(bk.URLs),
				"roots": len(bk.Roots), "subs": len(bk.Subs),
				"companies": len(bk.Companies), "unknown": len(bk.Unknown),
				"active": active,
			},
		}
		joined := strings.Join(append(append(append(append(append(append(
			[]string{}, bk.Companies...), bk.Roots...), bk.Subs...), bk.URLs...),
			bk.IPs...), bk.CIDRs...), ",")
		if dbID, err := core.SaveSessionWithRaw(entry.Target, joined, joined, dedupAssets, rawAll, meta); err != nil {
			log.Printf("[server] WARN smart SaveSession run_id=%s: %v", entry.ID, err)
		} else {
			entry.mu.Lock()
			entry.DBID = dbID
			entry.mu.Unlock()
		}
	}
}

// ---- small helpers ----

func setCurrent(e *runEntry, target string) {
	e.mu.Lock()
	e.CurrentTarget = target
	if e.TargetIdx < e.TargetTotal {
		e.TargetIdx++
	}
	e.mu.Unlock()
}

func boolForm(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func atoiForm(v string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	n := 0
	neg := false
	for i, c := range v {
		if i == 0 && c == '-' {
			neg = true
			continue
		}
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	if neg {
		return -n
	}
	return n
}

func stringSet(in []string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		m[strings.ToLower(s)] = struct{}{}
	}
	return m
}

// companyDomainSources 是所有"公司名→根域名"生产者（Accepts 含 company 且会写出
// Domain/Host 的源）。公司引导阶段只跑这些，拿到根域名后再交给完整 runner。
//
// 注意 tianyancha_public 不在此列：它只产工商元信息（Org/URL/Raw），不写 Domain/Host，
// 放进公司阶段只会白跑还占坑，根域名一个都提不出。
var companyDomainSources = []string{
	"aiqicha",    // 爱企查：解析 ICP 备案域名（需百度 cookie）
	"tianyancha", // 天眼查：ENScan 直连，控股穿透 + ICP 域名（需 tyc cookie；无 cookie 静默空）
	"bdziyi_icp", // bdziyi 工信部 ICP 异步查询（需 bdziyi cookie）
	"beianx",     // beianx.cn 备案反查（需 cookie，默认关闭）
	"qichacha",   // 企查查：页面正则抽域名（需 cookie）
	"zerozone_extra",
}

// icpDomainSources 备案号→备案域名的生产者。icp_search 与 icplishi 都免
// cookie；前者在专用查询站不可用时从第三方索引摘要恢复备案域名。
// beianx / bdziyi_icp 作为配置 cookie 后的增强源。
var icpDomainSources = []string{
	"icp_search", // 搜索索引摘要：被动兜底，不直连目标站
	"icplishi",   // icplishi.com：备案号反查全部子备案号根域名（免 cookie 免 key）
	"beianx",     // beianx.cn 备案反查（需 cookie）
	"bdziyi_icp", // bdziyi 工信部 ICP 异步查询（需 bdziyi cookie）
}

// companyStageRunnerConfig 构造公司引导阶段的 runner 配置。
// 从用户实际启用的源里挑出"公司名→域名"生产者——用户配了哪个 cookie 就用哪个；
// 若一个都没启用，回退到全部已知生产者（各源无 cookie 时自会静默返回空，不会误报）。
func companyStageRunnerConfig(base *runner.Config) *runner.Config {
	return stageRunnerConfig(base, companyDomainSources)
}

// icpStageRunnerConfig 构造备案号引导阶段的 runner 配置（备案号→备案域名）。
// icp_search / icplishi 免 cookie，即使用户没启用任何 ICP 源也能生效。
func icpStageRunnerConfig(base *runner.Config) *runner.Config {
	return stageRunnerConfig(base, icpDomainSources)
}

// stageRunnerConfig 通用引导阶段配置：从 base.EnabledSources 里挑出 stageSources 中
// 已启用的源；一个都没启用则回退到全部 stageSources（未配 cookie 的源自身返回空，无副作用）。
func stageRunnerConfig(base *runner.Config, stageSources []string) *runner.Config {
	pick := func(enabled []string) []string {
		enabledSet := stringSet(enabled)
		var out []string
		for _, name := range stageSources {
			if _, ok := enabledSet[name]; ok {
				out = append(out, name)
			}
		}
		if len(out) == 0 {
			out = append(out, stageSources...)
		}
		return out
	}
	if base == nil {
		return &runner.Config{EnabledSources: pick(nil)}
	}
	cfg := *base
	cfg.EnabledSources = pick(base.EnabledSources)
	cfg.OnEvent = base.OnEvent
	cfg.OnSourceResult = base.OnSourceResult
	return &cfg
}

// runTargetWithCompanyBootstrap 处理单目标：
//   - 公司名（classCorp）：先跑公司源（companyRR）产出控股关系并合并，再对解析出的
//     根域名逐个跑主 runner 做子域名/资产增强。
//   - 备案号（classICP）：先跑备案号源（icpRR，icplishi 优先）反查备案根域名，
//     再对每个根域名跑主 runner 增强。这条链就是"备案号 → 根域名 → 子域名"。
//   - 其它（域名/IP/URL…）：直接跑主 runner。
func runTargetWithCompanyBootstrap(ctx context.Context, target string, rr, companyRR, icpRR *runner.Runner, strict bool, emit func(runner.SourceEvent)) ([]*models.Asset, error) {
	cls, _ := classifyOne(target)
	if cls != classCorp && cls != classICP {
		return rr.Run(ctx, target)
	}

	// 一级：按目标类型选生产者。公司源产出的控股关系需跨源合并；备案号源只产域名，无需合并。
	var (
		stageRR    *runner.Runner
		stageLabel string
		mergeHold  bool
	)
	if cls == classICP {
		stageRR, stageLabel, mergeHold = icpRR, "icp_bootstrap", false
	} else {
		stageRR, stageLabel, mergeHold = companyRR, "company_bootstrap", true
	}

	stageAssets, err := stageRR.Run(ctx, target)
	if mergeHold {
		// 多源交叉：aiqicha + tianyancha 的控股关系(holds/invest)按公司名归一合并，
		// 同一子公司只留一条，记录各源比例与命中源，补单源盲区。非控股资产原样保留。
		stageAssets = mergeEquityAssets(stageAssets)
	}
	deduped := dedupPreserveAssets(stageAssets)
	all := append([]*models.Asset(nil), deduped...)
	roots := rootsFromAssets(deduped)
	if len(roots) == 0 && emit != nil {
		// 一级阶段没能解析出任何根域名。公司名多半是没配 cookie；
		// 备案号则可能是该号无备案域名或 icplishi 被限频。明确告知，避免误判为 bug。
		reason := "未从公司名解析出根域名：请为 aiqicha / tianyancha / beianx / bdziyi_icp / qichacha 至少一个配置 cookie（否则无法进入根域名收集阶段）"
		if cls == classICP {
			if err != nil {
				reason = "备案号引导源发生网络/上游错误且未解析出根域名；可稍后重试，或为 beianx / bdziyi_icp 配置有效 cookie"
			} else {
				reason = "备案号引导源均返回空：请确认备案号格式正确且当前仍有备案域名，或为 beianx / bdziyi_icp 配置有效 cookie"
			}
		}
		emit(runner.SourceEvent{Source: stageLabel, Phase: "done", Count: 0, Err: reason})
		if cls == classICP && err == nil {
			err = fmt.Errorf("%s", reason)
		}
	}
	if cls == classICP && len(roots) > 0 && err != nil {
		// 一个备案源失败、另一个源成功属于可恢复的部分失败。各单源错误已经
		// 通过 OnEvent 展示，不应再把已有根域名和后续增强结果整体标成 error。
		if emit != nil {
			emit(runner.SourceEvent{Source: stageLabel, Phase: "done", Count: len(roots),
				Err: "部分备案源不可用，已由其它来源解析根域名并继续采集"})
		}
		err = nil
	}
	// 二级：对每个根域名跑全套 domain 源做增强。这一层最容易引入噪声——
	// whois_reverse(共享注册人)、反查同 IP 等源会带回大量与本企业无关的域名
	// (影视站/医院/政府站等，多因 root 落在 CDN/共享 IP 或用了隐私注册人)。
	// 因此严格模式下把增强产出按"已发现根域名集合"收口：只保留真正属于这些
	// 根域名(或其子域/证书域)的资产。一级公司源的控股关系资产(无 host/domain)
	// 不进这一层，走上面的 all，不受影响。
	var enrich []*models.Asset
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		assets, runErr := rr.Run(ctx, root)
		enrich = append(enrich, assets...)
		if err == nil && runErr != nil {
			err = runErr
		}
	}
	if strict && len(roots) > 0 && len(enrich) > 0 {
		before := len(enrich)
		enrich = filterAssetsToRoots(roots, enrich)
		if emit != nil && before != len(enrich) {
			emit(runner.SourceEvent{Source: stageLabel, Phase: "done", Count: len(enrich),
				Err: fmt.Sprintf("增强资产按根域名收口：%d → %d(剔除与本企业无关的域名)", before, len(enrich))})
		}
	}
	all = append(all, enrich...)
	// Company/ICP targets are resolved through a bootstrap stage, so the
	// original target string itself is not a domain that strictFilter can
	// compare against. Apply the discovered root-domain scope to the complete
	// result, not only the enrichment stage. This keeps a mixed-target run from
	// reintroducing an unrelated host at the final union boundary while still
	// retaining company relationship records that intentionally have no host.
	if strict {
		all = filterBootstrapAssetsToRoots(roots, all, cls == classCorp)
	}
	return all, err
}

// filterAssetsToRoots 把资产按"是否属于 roots 中任一根域名(或其子域/证书域)"收口。
// 复用 strictFilter 的单域名归属判定：一个资产只要命中任一根就保留(取并集)。
// 用于公司/备案号 bootstrap 的二级增强阶段，剔除 whois_reverse / 反查同 IP 等源
// 因共享基础设施带回的无关域名。roots 为空或资产为空时原样返回。
func filterAssetsToRoots(roots []string, assets []*models.Asset) []*models.Asset {
	if len(roots) == 0 || len(assets) == 0 {
		return assets
	}
	keep := make(map[*models.Asset]struct{}, len(assets))
	for _, root := range roots {
		for _, a := range strictFilter(root, assets) {
			keep[a] = struct{}{}
		}
	}
	out := make([]*models.Asset, 0, len(keep))
	for _, a := range assets { // 保序输出
		if _, ok := keep[a]; ok {
			out = append(out, a)
		}
	}
	return out
}

// filterBootstrapAssetsToRoots applies the strict scope of a company/ICP
// bootstrap result. Assets without a host-like identity are relationship or
// metadata records; company collection needs to retain those records because
// they carry equity information rather than a network endpoint. Identified
// records must belong to one of the roots discovered for this target.
func filterBootstrapAssetsToRoots(roots []string, assets []*models.Asset, keepUnscoped bool) []*models.Asset {
	if len(assets) == 0 {
		return assets
	}
	if len(roots) == 0 {
		if !keepUnscoped {
			return nil
		}
		out := make([]*models.Asset, 0, len(assets))
		for _, asset := range assets {
			if asset != nil && !assetHasHostIdentity(asset) {
				out = append(out, asset)
			}
		}
		return out
	}
	allowed := make(map[*models.Asset]struct{}, len(assets))
	for _, asset := range filterAssetsToRoots(roots, assets) {
		allowed[asset] = struct{}{}
	}
	out := make([]*models.Asset, 0, len(assets))
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		if _, ok := allowed[asset]; ok || (keepUnscoped && !assetHasHostIdentity(asset)) {
			out = append(out, asset)
		}
	}
	return out
}

func assetHasHostIdentity(asset *models.Asset) bool {
	if asset == nil {
		return false
	}
	if strings.TrimSpace(asset.IP) != "" || strings.TrimSpace(asset.Host) != "" || strings.TrimSpace(asset.Domain) != "" || strings.TrimSpace(asset.URL) != "" {
		return true
	}
	for _, domain := range asset.CertDomains {
		if strings.TrimSpace(domain) != "" {
			return true
		}
	}
	return false
}

// mergeEquityAssets 跨源合并控股/投资关系资产(tag=holds/invest)。
// 同一子公司(按归一化名归组)只保留一条：记录命中的来源列表(equity_sources)、
// 各源比例(ratio_aiqicha / ratio_tianyancha ...)，展示 hold_ratio 取非空中的较大值。
// 非控股关系资产(有 host/domain 或非 holds/invest 标签)原样透传，不受影响。
func mergeEquityAssets(assets []*models.Asset) []*models.Asset {
	if len(assets) == 0 {
		return assets
	}
	type group struct {
		rep     *models.Asset     // 代表资产(首个命中)
		sources map[string]string // source -> 该源比例(可能空)
		members []*models.Asset   // 同组全部资产(用于按需回填代表资产缺失字段)
	}
	groups := map[string]*group{}
	order := []string{} // 保序：合并结果按首次出现顺序
	out := make([]*models.Asset, 0, len(assets))

	for _, a := range assets {
		if a == nil {
			continue
		}
		if !isEquityRelation(a) {
			out = append(out, a) // 非控股关系：原样保留
			continue
		}
		name := equityGroupName(a)
		if name == "" {
			out = append(out, a) // 取不到子公司名，无法归组，保留原样
			continue
		}
		g, ok := groups[name]
		if !ok {
			g = &group{rep: a, sources: map[string]string{}}
			groups[name] = g
			order = append(order, name)
		}
		g.members = append(g.members, a)
		g.sources[a.Source] = a.Raw["hold_ratio"]
	}

	// 把归组结果拼回代表资产：标注来源列表与各源比例、展示比例取最大。
	for _, name := range order {
		g := groups[name]
		rep := g.rep
		// 回填代表资产缺失的关系字段：仅当代表为空、另一源有值时补上，绝不覆盖非空值。
		// 场景：首个命中源缺 hold_level/parent_company（如无层级的关系资产），
		// 而同名的另一源带这些信息——不回填会静默丢失。
		for _, key := range []string{"hold_level", "parent_company", "related_pid"} {
			if rep.Raw[key] != "" {
				continue
			}
			for _, m := range g.members {
				if m != rep && m.Raw[key] != "" {
					rep.WithRaw(key, m.Raw[key])
					break
				}
			}
		}
		srcNames := make([]string, 0, len(g.sources))
		best := ""
		for src, ratio := range g.sources {
			srcNames = append(srcNames, src)
			if ratio != "" {
				rep.WithRaw("ratio_"+src, ratio)
				if ratioToFloatEq(ratio) > ratioToFloatEq(best) {
					best = ratio
				}
			}
		}
		sort.Strings(srcNames)
		rep.WithRaw("equity_sources", strings.Join(srcNames, ","))
		if len(srcNames) > 1 {
			rep.WithTags("multi_source")
		}
		if best != "" {
			rep.WithRaw("hold_ratio", best)
		}
		out = append(out, rep)
	}
	return out
}

// isEquityRelation 判断是否为控股/投资关系资产(无 host/domain 维度、带 holds/invest 标签)。
func isEquityRelation(a *models.Asset) bool {
	if a.Host != "" || a.Domain != "" {
		return false // 带主机维度的(如子公司 ICP 域名)不参与合并，走正常采集
	}
	for _, t := range a.Tags {
		switch strings.ToLower(t) {
		case "holds", "invest", "branch":
			return true
		}
	}
	return a.Raw != nil && a.Raw["hold_ratio"] != ""
}

// equityGroupName 取用于归组的归一化子公司名(小写、去空白/全角空格/常见括号差异)。
func equityGroupName(a *models.Asset) string {
	name := a.Raw["related_company"]
	if name == "" {
		name = a.Title
	}
	name = strings.ToLower(strings.TrimSpace(name))
	// 归一化括号与空白，降低同名不同写法的漏合并；不动公司主体字。
	replacer := strings.NewReplacer(
		"（", "(", "）", ")", "　", "", " ", "", "\t", "",
	)
	return replacer.Replace(name)
}

// ratioToFloatEq 解析比例展示串为数值(用于取最大)；解析失败返回 -1。
func ratioToFloatEq(raw string) float64 {
	raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	if raw == "" {
		return -1
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return -1
	}
	return v
}

func rootsFromAssets(assets []*models.Asset) []string {
	seen := map[string]struct{}{}
	add := func(raw string) {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" {
			return
		}
		if root := core.RootDomain(raw); root != "" {
			seen[root] = struct{}{}
		}
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		add(a.Domain)
		add(a.Host)
		add(a.URL)
		if a.Raw != nil {
			add(a.Raw["domain"])
			add(a.Raw["host"])
			add(a.Raw["url"])
		}
	}
	return setToSlice(seen)
}

func dedupPreserveAssets(assets []*models.Asset) []*models.Asset {
	seen := map[string]struct{}{}
	out := make([]*models.Asset, 0, len(assets))
	for i, a := range assets {
		if a == nil {
			continue
		}
		key := a.Key()
		if key == "" {
			key = fallbackAssetKey(i, a)
		}
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, a)
	}
	return out
}

func fallbackAssetKey(idx int, a *models.Asset) string {
	if a == nil {
		return ""
	}
	parts := []string{a.Source, a.Title, a.Org, a.ICP, strings.Join(a.Products, ",")}
	if a.Raw != nil {
		for _, k := range []string{"field", "company", "pid", "id", "supplier", "bidding_title", "wechat_id", "raw_json"} {
			if v := strings.TrimSpace(a.Raw[k]); v != "" {
				parts = append(parts, k+"="+v)
			}
		}
	}
	key := strings.ToLower(strings.Join(parts, "|"))
	if strings.Trim(key, "| ") == "" {
		return fmt.Sprintf("idx:%d", idx)
	}
	return key
}

func setToSlice(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clampConc(req, def, max int) int {
	if req <= 0 {
		return def
	}
	if req > max {
		return max
	}
	return req
}

func maxIntS(a, b int) int {
	if a > b {
		return a
	}
	return b
}
