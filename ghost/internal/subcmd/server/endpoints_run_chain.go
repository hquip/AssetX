// Post-passive auto active chain for /api/run with Active=true.
//
// When the user ticks 主动模式 on the top form, after the passive runner finishes
// we mine the collected assets for hosts / roots / IPs / URLs and fan out
// into the seven active probes. Stage order is tuned for maximum recall —
// "完整 > 速度" — so we never drop pivots for speed; the cost is bounded by
// the run's overall ctx deadline only.
//
//	subbrute  → enumerate per root
//	portscan  → top1000 by default, 'all' (full 65535) for ≤2 IPs;
//	            banner is promoted into Asset.Service / Asset.Port
//	httpx-1   → every host + every URL + every IP:port from portscan
//	tlscert   → live TLS + favicon, then mine SANs for new hostnames
//	httpx-2   → SAN-only second pass so siblings get into the alive set
//	webmeta   → all alive URLs (primary + SAN pass merged)
//	dnsadv    → subdomain-takeover per root (AXFR disabled by default via
//	            chainEnableDNSAXFR — public zone transfers almost never succeed)
//
// WHOIS/RDAP and ASN mapping are metadata-only stages that never expand the
// attack surface; they are compiled out by default (chainEnableWhoisRDAP /
// chainEnableASN = false) to avoid their large serial cost.
//
// JavaScript collection is intentionally excluded from the automatic active
// chain. It runs from the project-bound JS intelligence workflow instead.
//
// Every stage emits start/done events into entry.Events so the dashboard's
// existing progress UI and SSE stream keep working without changes.
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	neturl "net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/active/asn"
	"github.com/hquip/agent_ai/pkg/active/cdninfo"
	"github.com/hquip/agent_ai/pkg/active/dnsadv"
	"github.com/hquip/agent_ai/pkg/active/dnsrecord"
	"github.com/hquip/agent_ai/pkg/active/httpx"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/active/portscan"
	"github.com/hquip/agent_ai/pkg/active/subdomain"
	"github.com/hquip/agent_ai/pkg/active/tlscert"
	"github.com/hquip/agent_ai/pkg/active/webmeta"
	"github.com/hquip/agent_ai/pkg/active/whoisrdap"
	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/runner"
)

// chainPivots is what we mine out of (passive assets + original targets) to
// feed every downstream stage.
type chainPivots struct {
	Hosts map[string]struct{} // bare FQDNs (no port)
	Roots map[string]struct{} // eTLD+1
	IPs   map[string]struct{} // IPv4/v6 literals
	SANs  map[string]struct{} // certificate SANs, kept separate for SAN reprobe
	// IPRoots preserves the relationship needed to keep metadata-only ASN
	// results visible in strict mode and in multi-target runs.
	IPRoots map[string]map[string]struct{}
	URLs    map[string]struct{} // full URLs with scheme
}

// Chain caps — sized for maximum recall on realistic enterprise targets.
// We let runs take longer but never silently drop pivots. The overall run
// budget still caps things (context deadline propagates).
const (
	chainMaxRootsForBrute     = 50    // subbrute per root cap
	chainMaxIPsForScan        = 65536 // portscan IPs cap (one /16 worth)
	chainMaxHTTPXInputs       = 100000
	chainMaxTLSTargets        = 5000
	chainMaxJSSeeds           = 500
	chainMaxRootsForDNS       = 200
	chainMaxSANReprobe        = 5000 // SAN-new hosts re-fed into httpx pass 2
	chainMaxMetadataHosts     = 500  // CDN/WHOIS metadata fan-out cap
	adaptivePortPresetTiny    = 2    // ≤ this many IPs → scan full 65535
	adaptivePortPresetDefault = "top1000"
	maxHiddenRawValueBytes    = 128 * 1024

	// 两段式端口扫描：大批量目标先用 top100 短超时快扫探活，只对 TCP 栈有
	// 响应的主机再跑 top1000 深扫。chainDiscoveryThreshold 以下的小目标集直接
	// 深扫（探活收益不抵一次额外握手，且小集合多为用户特意指定、不宜漏报）。
	// chainDiscoveryPerHost 放大单主机并发，让一台主机的 top100 一波打完。
	chainDiscoveryThreshold = 16
	chainDiscoveryPreset    = "top100"
	chainDiscoveryTimeout   = 800 * time.Millisecond
	chainDiscoveryPerHost   = 100

	// 直接砍掉三个低价值/纯浪费的主动阶段（保留代码，回退只需把开关翻回 true）：
	//   - whoisrdap：WHOIS/RDAP 只产生注册信息，不扩攻击面（反查兄弟域已禁用）
	//   - asn：IP→ASN 映射，注释明示 prefix 不喂 portscan，metadata-only
	//   - dnsadv 的 AXFR：公网区域传送近乎必被拒，每根白等 8s 超时、产出恒 0
	chainEnableWhoisRDAP = false
	chainEnableASN       = false
	chainEnableDNSAXFR   = false
)

// extractChainPivots mines hosts / roots / IPs / URLs from raw passive results
// plus the original user-supplied targets. All IP-literal hosts are sent to
// the IP bucket so portscan picks them up.
func extractChainPivots(targets []string, assets []*models.Asset) chainPivots {
	pv := chainPivots{
		Hosts:   map[string]struct{}{},
		Roots:   map[string]struct{}{},
		IPs:     map[string]struct{}{},
		IPRoots: map[string]map[string]struct{}{},
		SANs:    map[string]struct{}{},
		URLs:    map[string]struct{}{},
	}
	addIP := func(raw string, roots ...string) {
		ip := strings.Trim(strings.TrimSpace(raw), "[]")
		if !isIPLiteral(ip) {
			return
		}
		pv.IPs[ip] = struct{}{}
		for _, root := range roots {
			root = strings.ToLower(strings.TrimSpace(root))
			if root == "" || isIPLiteral(root) || !strings.Contains(root, ".") {
				continue
			}
			if pv.IPRoots[ip] == nil {
				pv.IPRoots[ip] = map[string]struct{}{}
			}
			pv.IPRoots[ip][root] = struct{}{}
		}
	}
	addHost := func(raw string) string {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			return ""
		}
		if strings.Contains(h, "://") {
			if u, err := neturl.Parse(h); err == nil && u.Hostname() != "" {
				h = strings.ToLower(u.Hostname())
			}
		} else if host, _, err := net.SplitHostPort(h); err == nil {
			h = strings.ToLower(host)
		}
		// Strip optional :port tail (skip for IPv6-in-brackets).
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
			h = h[:i]
		}
		h = strings.Trim(h, ".")
		// Wildcard / leading-dot artefacts from cert SANs.
		h = strings.TrimPrefix(h, "*.")
		if h == "" {
			return ""
		}
		if isIPLiteral(h) {
			addIP(h)
			return ""
		}
		// 邮箱不是可扫描的采集目标：部分被动源（泄露/情报聚合，如 zerozone/intelx）
		// 会把 registrant/泄露邮箱直接写进 Asset.Host。若不剔除，RootDomain 会把
		// 整个 user@domain 当成一个 eTLD+1 root，导致 subbrute/dnsrecord/portscan
		// 对形如 qzhang@ctrip.com 的"目标"空跑。含 @ 一律不作为主动链目标。
		if strings.Contains(h, "@") {
			return ""
		}
		if !strings.Contains(h, ".") {
			return ""
		}
		pv.Hosts[h] = struct{}{}
		if root := core.RootDomain(h); root != "" {
			pv.Roots[root] = struct{}{}
			return root
		}
		return ""
	}
	for _, t := range targets {
		if parsed, err := neturl.Parse(strings.TrimSpace(t)); err == nil && parsed.Hostname() != "" &&
			(parsed.Scheme == "http" || parsed.Scheme == "https") {
			addHost(parsed.Hostname())
			parsed.Fragment = ""
			pv.URLs[parsed.String()] = struct{}{}
			continue
		}
		addHost(t)
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		var roots []string
		for _, raw := range []string{a.Host, a.Domain} {
			if root := addHost(raw); root != "" {
				roots = append(roots, root)
			}
		}
		if a.IP != "" && isIPLiteral(a.IP) {
			addIP(a.IP, roots...)
		}
		if a.URL != "" && a.Source != "tianyancha_public" {
			if u, err := neturl.Parse(a.URL); err == nil && u.Host != "" {
				if root := addHost(u.Hostname()); root != "" {
					roots = append(roots, root)
				}
				pv.URLs[a.URL] = struct{}{}
			}
		}
		// Cert SAN list from passive engines (fofa/quake/etc.) is already a
		// goldmine — extract any siblings we don't have yet.
		for _, cd := range a.CertDomains {
			if root := addHost(cd); root != "" {
				roots = append(roots, root)
			}
			san := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimSpace(cd), "*."), "."))
			if san != "" && strings.Contains(san, ".") && !isIPLiteral(san) {
				pv.SANs[san] = struct{}{}
			}
		}
		if a.IP != "" && isIPLiteral(a.IP) {
			addIP(a.IP, roots...)
		}
	}
	return pv
}

// planChainSteps returns the upfront step count the progress bar should expect
// once the active chain kicks in. Matches the start/done pairs emitted by
// runAutoActiveChain.
func planChainSteps(pv chainPivots) int {
	steps := 0
	bruteRoots := len(pv.Roots)
	if bruteRoots > chainMaxRootsForBrute {
		bruteRoots = chainMaxRootsForBrute
	}
	steps += bruteRoots // subbrute per root
	metadataRoots := len(pv.Roots)
	if metadataRoots > chainMaxRootsForDNS {
		metadataRoots = chainMaxRootsForDNS
	}
	steps += metadataRoots // dnsrecord per root
	if chainEnableWhoisRDAP {
		steps += metadataRoots // whoisrdap per root
	}
	steps++ // cdninfo batch
	if chainEnableASN {
		steps++ // asn batch
	}
	steps++ // portscan (always emits start/done, even with 0 IPs)
	steps++ // httpx pass 1
	steps++ // tlscert (always emits)
	steps++ // httpx pass 2 (SAN reprobe)
	steps++ // webmeta
	dnsRoots := len(pv.Roots)
	if dnsRoots > chainMaxRootsForDNS {
		dnsRoots = chainMaxRootsForDNS
	}
	steps += dnsRoots // dnsadv per root
	return steps
}

// chainDNSAdvMode 决定 dnsadv 的模式：默认 "takeover"（已砍掉 AXFR——公网区域
// 传送近乎必被拒、每根白等 8s 超时、产出恒 0），仅当 chainEnableDNSAXFR 打开时
// 才恢复 "both"。takeover 子域接管检测本身有价值，予以保留。
func chainDNSAdvMode() string {
	if chainEnableDNSAXFR {
		return "both"
	}
	return "takeover"
}

// postCollectionPlan separates the lightweight HTTP probe from the complete
// active chain. A probe-only run must never silently expand into DNS, port,
// TLS, crawling, or subdomain enumeration stages.
func postCollectionPlan(req *searchReq, pv chainPivots) (onlyStage string, steps int, enabled bool) {
	if req == nil || (!req.Active && !req.Probe) {
		return "", 0, false
	}
	if !req.Active {
		// The httpx stage emits one start/done pair even with no inputs.
		return "httpx", 1, true
	}
	steps = planChainSteps(pv)
	if req.DNSBrute {
		steps -= min(len(pv.Roots), chainMaxRootsForBrute)
	}
	if !req.PortScan {
		// 端口扫描默认关闭时主动链会跳过 portscan 阶段（不 emit start/done），
		// 对应扣掉 planChainSteps 为它预留的 1 步，否则进度条永远卡在 <100%。
		steps--
	}
	return "", steps, true
}

// adaptivePortPreset picks a port preset by target population. ≤2 IPs (typical
// when the user pasted one target) scans the entire TCP range; otherwise we
// fall back to top1000 to keep bulk scans bounded while still covering the
// long tail of K8s / DB / mgmt ports beyond nmap top-100.
func adaptivePortPreset(ipCount int) string {
	if ipCount <= adaptivePortPresetTiny {
		return "all"
	}
	return adaptivePortPresetDefault
}

// discoverAliveIPs 对 ips 跑一遍 top100 短超时快扫，返回 TCP 栈有响应（任一
// 端口 open/closed/reset）的存活主机子集。这是昂贵的 top1000 深扫的前置过滤：
// 枚举出的死 IP / 停放域名很多，直接对它们深扫会在每台死主机上白等约 75s
// （1000 端口 × 超时 ÷ 单主机并发）。探活出错时原样返回输入，保证探活阶段
// 只会“少扫死主机”，绝不会“漏掉活主机”。
func discoverAliveIPs(ctx context.Context, ips []string, conc int) []string {
	disc := portscan.New(portscan.Config{
		PortPreset:         chainDiscoveryPreset,
		Protocol:           "tcp",
		Concurrency:        clampConc(conc, 1, 2000),
		PerHostConcurrency: chainDiscoveryPerHost,
		Timeout:            chainDiscoveryTimeout,
		RetryTimeout:       chainDiscoveryTimeout,
		RetryPerPort:       0, // 探活不重试：靠 top100 里其它端口兜底，够快够稳
	})
	report, err := disc.RunReport(ctx, ips, nil)
	if err != nil || report == nil {
		return ips
	}
	return aliveIPsFromReport(report, ips)
}

// aliveIPsFromReport 从探活报告里挑出存活主机：只要某 IP 的任一端口返回了
// 确定性的 TCP 栈响应（open=SYN-ACK，closed/reset=RST）就算在线；全程只有
// timeout/filtered/error 的主机判为静默（可能已死或被防火墙静默丢弃）并跳过。
// 结果按 order 原顺序输出并去重，纯函数便于单测。
func aliveIPsFromReport(report *portscan.ScanReport, order []string) []string {
	if report == nil {
		return order
	}
	alive := make(map[string]struct{})
	for _, r := range report.Results {
		if r == nil {
			continue
		}
		switch r.State {
		case portscan.StateOpen, portscan.StateClosed, portscan.StateReset:
			if ip := strings.Trim(r.IP, "[]"); ip != "" {
				alive[ip] = struct{}{}
			}
			if r.Target != "" {
				alive[strings.Trim(r.Target, "[]")] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(order))
	seen := make(map[string]struct{}, len(order))
	for _, ip := range order {
		key := strings.Trim(ip, "[]")
		if _, ok := alive[key]; !ok {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func chainDNSServers(ctx context.Context) []string {
	cfg, ok := netx.ConfigFromContext(ctx)
	if !ok || cfg.DNSOff {
		return nil
	}
	return append([]string(nil), cfg.DNSServers...)
}

func activeStageKey(stage, target string) string {
	return "active:" + strings.ToLower(strings.TrimSpace(stage)) + ":" + strings.ToLower(strings.TrimSpace(target))
}

func stageCheckpointReusable(state core.CheckpointSourceState, target, fingerprint string) bool {
	if state.Status != "success" && state.Status != "empty" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(state.Target), strings.TrimSpace(target)) &&
		strings.EqualFold(strings.TrimSpace(state.Fingerprint), strings.TrimSpace(fingerprint))
}

// activeStageFingerprint binds a checkpoint to both the runner configuration
// and the exact stage inputs. A task can keep the same global config while its
// passive results (and therefore its active pivots) change after a retry.
func activeStageFingerprint(base, stage string, inputs []string) string {
	values := append([]string(nil), inputs...)
	sort.Strings(values)
	h := sha256.New()
	_, _ = h.Write([]byte(base))
	_, _ = h.Write([]byte("\x00" + strings.ToLower(strings.TrimSpace(stage)) + "\x00"))
	for _, value := range values {
		_, _ = h.Write([]byte(strings.TrimSpace(value)))
		_, _ = h.Write([]byte{'\x00'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func activeStageMatches(onlyStage, onlyTarget, stage, target string) bool {
	if strings.TrimSpace(onlyStage) == "" {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(onlyStage), strings.TrimSpace(stage)) {
		return false
	}
	return strings.TrimSpace(onlyTarget) == "" || strings.EqualFold(strings.TrimSpace(onlyTarget), strings.TrimSpace(target))
}

func activeStageCanSkip(completed map[string]core.CheckpointSourceState, onlyStage, onlyTarget, stage, target, fingerprint string) bool {
	if strings.TrimSpace(onlyStage) != "" {
		return false
	}
	return stageCheckpointReusable(completed[activeStageKey(stage, target)], target, fingerprint)
}

func (s *server) loadStageCheckpoint(id string) map[string]core.CheckpointSourceState {
	if !s.dbReady || strings.TrimSpace(id) == "" {
		return nil
	}
	// 只要 stage 状态，用 meta 读法：资产可能是 GB 级，这里一个字节都不该加载。
	cp, err := core.LoadTaskCheckpointMeta(id)
	if err != nil {
		log.Printf("[checkpoint] load stages %s: %v", id, err)
		return nil
	}
	return cp.StageStates
}

func (s *server) loadStageCheckpointAssets(id, key string) []*models.Asset {
	if !s.dbReady || strings.TrimSpace(id) == "" || strings.TrimSpace(key) == "" {
		return nil
	}
	assets, err := core.LoadTaskCheckpointStageAssets(id, key)
	if err != nil {
		return nil
	}
	return append([]*models.Asset(nil), assets...)
}

func (s *server) saveStageCheckpoint(entry *runEntry, key, stage, target, fingerprint string, count int, errMsg string, assets []*models.Asset) {
	if !s.dbReady || entry == nil {
		return
	}
	state := core.CheckpointSourceState{
		Status:      "success",
		Target:      target,
		Fingerprint: fingerprint,
		Count:       count,
		Error:       errMsg,
		Retryable:   errMsg != "",
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	if errMsg != "" {
		state.Status = "error"
		state.Reason = "active stage failed"
	}
	if count == 0 && errMsg == "" {
		state.Status = "empty"
	}
	if err := core.UpdateTaskCheckpointStage(entry.ID, key, state, assets); err != nil {
		log.Printf("[checkpoint] update stage %s/%s: %v", stage, target, err)
	}
}

type portscanCheckpointProgress struct {
	CompletedKeys []string           `json:"completed_keys"`
	Stats         portscan.ScanStats `json:"stats"`
}

func loadPortscanResumeKeys(state core.CheckpointSourceState) []string {
	if len(state.Progress) == 0 {
		return nil
	}
	var progress portscanCheckpointProgress
	if err := json.Unmarshal(state.Progress, &progress); err != nil {
		return nil
	}
	return append([]string(nil), progress.CompletedKeys...)
}

func portscanResultCanResume(result *portscan.Result) bool {
	if result == nil {
		return false
	}
	return result.State == portscan.StateOpen || result.State == portscan.StateClosed
}

func (s *server) savePortscanProgressCheckpoint(entry *runEntry, key, target, fingerprint string, progress portscanCheckpointProgress, assets []*models.Asset, finalStatus, errMsg string) {
	if !s.dbReady || entry == nil {
		return
	}
	raw, err := json.Marshal(progress)
	if err != nil {
		return
	}
	state := core.CheckpointSourceState{
		Status: "running", Target: target, Fingerprint: fingerprint,
		Count: len(assets), Completed: progress.Stats.Completed,
		Total: progress.Stats.Total, Progress: raw,
		Error: errMsg, Retryable: errMsg != "",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if finalStatus != "" {
		state.Status = finalStatus
		state.Reason = "portscan progress checkpoint"
	}
	if state.Status == "error" {
		state.Reason = "portscan requires retry"
	}
	if err := core.UpdateTaskCheckpointStage(entry.ID, key, state, assets); err != nil {
		log.Printf("[checkpoint] update portscan progress: %v", err)
	}
}

// runHiddenAssetStages collects metadata that is useful for finding hidden
// infrastructure without automatically turning broad pivots into scans. DNS
// records, CDN origin candidates, WHOIS/RDAP data and ASN mappings are stored
// as scoped metadata assets; ASN prefixes are deliberately not fed to portscan
// in the same run.
func (s *server) runHiddenAssetStages(ctx context.Context, entry *runEntry, pv chainPivots, hosts map[string]struct{}, conc, timeoutSec int, fingerprint, onlyStage, onlyTarget string, completed map[string]core.CheckpointSourceState) []*models.Asset {
	var extra []*models.Asset
	emit := func(name, target, phase string, count int, dur time.Duration, errMsg string) {
		entry.appendEvent(runner.SourceEvent{
			Source: name + "[" + target + "]", Phase: phase,
			Count: count, Dur: dur, Err: errMsg,
		})
	}
	roots := setToSlice(pv.Roots)
	if len(roots) > chainMaxRootsForDNS {
		roots = roots[:chainMaxRootsForDNS]
	}
	metadataTimeout := time.Duration(maxIntS(timeoutSec, 15)) * time.Second
	dnsServers := chainDNSServers(ctx)
	wantsStage := func(stage, target string) bool {
		if onlyStage != "" && !strings.EqualFold(strings.TrimSpace(onlyStage), stage) {
			return false
		}
		return strings.TrimSpace(onlyTarget) == "" || strings.EqualFold(strings.TrimSpace(onlyTarget), strings.TrimSpace(target))
	}
	canSkip := func(stage, target string) bool {
		if onlyStage != "" {
			return false
		}
		return stageCheckpointReusable(completed[activeStageKey(stage, target)], target, fingerprint)
	}
	emitSkipped := func(stage, target string) {
		state := completed[activeStageKey(stage, target)]
		emit(stage, target, "start", 0, 0, "")
		emit(stage, target, "done", state.Count, 0, state.Error)
	}

	// Complete DNS records expose mail, SSO, VPN, DKIM, SRV and verification
	// services that ordinary A/AAAA subdomain collection misses.
	for _, root := range roots {
		if !wantsStage("dnsrecord", root) {
			continue
		}
		if canSkip("dnsrecord", root) {
			emitSkipped("dnsrecord", root)
			continue
		}
		if ctx.Err() != nil {
			break
		}
		stageStart := len(extra)
		entry.mu.Lock()
		entry.CurrentTarget = "dnsrecord:" + root
		entry.mu.Unlock()
		emit("dnsrecord", root, "start", 0, 0, "")
		t0 := time.Now()
		result := dnsrecord.Lookup(ctx, root, dnsrecord.Config{
			Resolvers:         dnsServers,
			UseSystemResolver: len(dnsServers) == 0,
			Timeout:           minDuration(metadataTimeout, 5*time.Second),
			Concurrency:       clampConc(conc, 1, 32),
		})
		for _, rr := range result.Records {
			if rr == nil || rr.Name == "" {
				continue
			}
			a := models.NewAsset().WithDomain(root).WithHost(rr.Name).WithSource("dnsrecord")
			if isIPLiteral(rr.Value) && (rr.Type == "A" || rr.Type == "AAAA") {
				a.WithIP(rr.Value)
			}
			a.Tags = append(a.Tags, "auto-active", "dns-record")
			a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
			a.Raw = map[string]string{
				"type":      rr.Type,
				"value":     rr.Value,
				"dedup_key": hiddenAssetKey("dnsrecord", root, rr.Name, rr.Type, rr.Value, strconv.Itoa(int(rr.Priority)), strconv.Itoa(int(rr.Port))),
			}
			if rr.Priority > 0 {
				a.Raw["priority"] = strconv.Itoa(int(rr.Priority))
			}
			if rr.Port > 0 {
				a.Raw["port"] = strconv.Itoa(int(rr.Port))
			}
			extra = append(extra, a)
		}
		for _, token := range result.Tokens {
			if token == nil {
				continue
			}
			a := models.NewAsset().WithDomain(root).WithSource("dnsrecord_token")
			a.Tags = append(a.Tags, "auto-active", "dns-token", token.Provider)
			a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
			a.Raw = map[string]string{
				"provider":  token.Provider,
				"type":      token.Type,
				"value":     token.Value,
				"raw":       token.Raw,
				"dedup_key": hiddenAssetKey("dnsrecord_token", root, token.Provider, token.Type, token.Value, token.Raw),
			}
			extra = append(extra, a)
		}
		stageCount := len(result.Records) + len(result.Tokens)
		emit("dnsrecord", root, "done", stageCount, time.Since(t0), "")
		s.saveStageCheckpoint(entry, activeStageKey("dnsrecord", root), "dnsrecord", root, fingerprint, stageCount, "", extra[stageStart:])
	}

	// WHOIS/RDAP is intentionally metadata-only here. Reverse-WHOIS sibling
	// expansion remains an explicit operation so shared registrant data cannot
	// silently introduce unrelated domains into a strict run.
	for _, root := range roots {
		if !chainEnableWhoisRDAP {
			break // 已砍掉 WHOIS/RDAP（metadata-only，不扩攻击面）
		}
		if !wantsStage("whoisrdap", root) {
			continue
		}
		if canSkip("whoisrdap", root) {
			emitSkipped("whoisrdap", root)
			continue
		}
		if ctx.Err() != nil {
			break
		}
		stageStart := len(extra)
		entry.mu.Lock()
		entry.CurrentTarget = "whoisrdap:" + root
		entry.mu.Unlock()
		emit("whoisrdap", root, "start", 0, 0, "")
		t0 := time.Now()
		result := whoisrdap.Lookup(ctx, whoisrdap.Config{
			Inputs:            []string{root},
			DoRDAP:            true,
			DoWHOIS:           true,
			DoReverseWHOIS:    false,
			MaxSiblingDomains: 0,
			HTTPTimeout:       minDuration(metadataTimeout, 12*time.Second),
			WHOISTimeout:      minDuration(metadataTimeout, 8*time.Second),
			Concurrency:       1,
		})
		count := 0
		var errs []string
		for _, rec := range result.Records {
			if rec == nil {
				continue
			}
			if rec.Err != "" {
				errs = append(errs, rec.Err)
			}
			host := rec.Domain
			if host == "" {
				host = root
			}
			a := models.NewAsset().WithDomain(root).WithHost(host).WithSource("whoisrdap")
			a.Tags = append(a.Tags, "auto-active", "registration")
			a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
			a.Raw = copyMetadataRaw(rec.Raw)
			if a.Raw == nil {
				a.Raw = map[string]string{}
			}
			for k, v := range map[string]string{
				"kind":          rec.Kind,
				"handle":        rec.Handle,
				"registrar":     rec.Registrar,
				"registrar_url": rec.RegistrarURL,
				"whois_server":  rec.WHOISServer,
				"status":        strings.Join(rec.Status, ","),
				"nameservers":   strings.Join(rec.Nameservers, ","),
				"created_at":    rec.CreatedAt,
				"updated_at":    rec.UpdatedAt,
				"expires_at":    rec.ExpiresAt,
				"ip_network":    rec.IPNetwork,
				"ip_country":    rec.IPCountry,
				"ip_org":        rec.IPOrg,
				"sources":       strings.Join(rec.Sources, ","),
				"error":         rec.Err,
			} {
				if v != "" {
					a.Raw[k] = v
				}
			}
			contacts := make([]string, 0, len(rec.Contacts))
			for _, c := range rec.Contacts {
				if c == nil {
					continue
				}
				contacts = append(contacts, strings.Join([]string{c.Role, c.Name, c.Organization, c.Email, c.Phone, c.Country}, "|"))
			}
			if len(contacts) > 0 {
				a.Raw["contacts"] = strings.Join(contacts, ";")
			}
			a.Raw["dedup_key"] = hiddenAssetKey("whoisrdap", root, host)
			extra = append(extra, a)
			count++
		}
		errMsg := joinHiddenErrors(errs)
		emit("whoisrdap", root, "done", count, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("whoisrdap", root), "whoisrdap", root, fingerprint, count, errMsg, extra[stageStart:])
	}

	// CDN/origin hunting uses passive DNS and a small hostname cap. Candidate
	// IPs remain attached to their discovered root so strict result filtering
	// keeps the relationship visible without treating them as new scan targets.
	hostList := make([]string, 0, len(hosts))
	for host := range hosts {
		if strings.Contains(host, ":") || isIPLiteral(host) || !strings.Contains(host, ".") {
			continue
		}
		hostList = append(hostList, host)
	}
	sort.Strings(hostList)
	if len(hostList) > chainMaxMetadataHosts {
		hostList = hostList[:chainMaxMetadataHosts]
	}
	if wantsStage("cdninfo", "batch") && canSkip("cdninfo", "batch") {
		emitSkipped("cdninfo", "batch")
	} else if wantsStage("cdninfo", "batch") {
		emit("cdninfo", "batch", "start", 0, 0, "")
		cdnStageStart := len(extra)
		t0 := time.Now()
		cdnCount := 0
		var cdnErrs []string
		if len(hostList) > 0 && ctx.Err() == nil {
			cfg := s.configSnapshot()
			result := cdninfo.Detect(ctx, cdninfo.Config{
				Hosts:             hostList,
				Resolvers:         dnsServers,
				UseSystemResolver: len(dnsServers) == 0,
				HTTPTimeout:       minDuration(metadataTimeout, 10*time.Second),
				DNSTimeout:        minDuration(metadataTimeout, 4*time.Second),
				Concurrency:       clampConc(conc, 1, 32),
				DoPassiveDNS:      true,
				MaxPassiveRecords: 100,
				SecurityTrailsKey: sourceConfigKey(cfg.GetSourceConfig("securitytrails")),
				VirusTotalKey:     sourceConfigKey(cfg.GetSourceConfig("virustotal")),
			})
			for _, rep := range result.Hosts {
				if rep == nil {
					continue
				}
				if rep.Err != "" {
					cdnErrs = append(cdnErrs, rep.Err)
				}
				a := models.NewAsset().WithDomain(core.RootDomain(rep.Host)).WithHost(rep.Host).WithSource("cdninfo")
				a.Tags = append(a.Tags, "auto-active", "cdn")
				if len(rep.FrontIPs) > 0 {
					a.IP = rep.FrontIPs[0]
				}
				vendors := make([]string, 0, len(rep.Vendors))
				for _, vendor := range rep.Vendors {
					if vendor != nil && vendor.Vendor != "" {
						vendors = append(vendors, vendor.Vendor)
					}
				}
				a.Raw = map[string]string{
					"vendors":     strings.Join(vendors, ","),
					"cname_chain": strings.Join(rep.CNAMEChain, ","),
					"http_status": strconv.Itoa(rep.HTTPStatus),
					"dedup_key":   hiddenAssetKey("cdninfo", rep.Host),
				}
				extra = append(extra, a)
				cdnCount++
				for _, candidate := range rep.OriginCandidates {
					if candidate == nil {
						continue
					}
					for _, ip := range candidate.IPs {
						origin := models.NewAsset().WithDomain(core.RootDomain(rep.Host)).WithHost(candidate.Label).WithIP(ip).WithSource("cdn_origin")
						origin.Tags = append(origin.Tags, "auto-active", "origin-candidate")
						origin.UpdateTime = time.Now().UTC().Format(time.RFC3339)
						origin.Raw = map[string]string{
							"pivot_host":       rep.Host,
							"candidate_source": candidate.Source,
							"note":             candidate.Note,
							"dedup_key":        hiddenAssetKey("cdn_origin", core.RootDomain(rep.Host), candidate.Label, ip),
						}
						extra = append(extra, origin)
						cdnCount++
					}
				}
			}
		}
		errMsg := joinHiddenErrors(cdnErrs)
		if errMsg == "" {
			errMsg = contextErrorString(ctx)
		}
		emit("cdninfo", "batch", "done", cdnCount, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("cdninfo", "batch"), "cdninfo", "batch", fingerprint, cdnCount, errMsg, extra[cdnStageStart:])
	}

	// ASN expansion is metadata-only. It records the mapping and announced
	// prefix on the original IP asset; it does not enqueue every BGP prefix.
	if !chainEnableASN {
		return extra // 已砍掉 ASN 映射（metadata-only，prefix 不喂 portscan）
	}
	if !wantsStage("asn", "batch") {
		return extra
	}
	if canSkip("asn", "batch") {
		emitSkipped("asn", "batch")
		return extra
	}
	emit("asn", "batch", "start", 0, 0, "")
	asnStageStart := len(extra)
	t0 := time.Now()
	asnCount := 0
	if len(pv.IPs) > 0 && ctx.Err() == nil {
		result := asn.Lookup(ctx, asn.Config{
			Inputs:            setToSlice(pv.IPs),
			ResolveHostnames:  true,
			SkipIPv6:          false,
			MaxASNs:           50,
			MaxPrefixesPerASN: 2000,
			HTTPTimeout:       minDuration(metadataTimeout, 15*time.Second),
			Concurrency:       clampConc(conc, 1, 8),
		})
		var asnErrs []string
		for _, mapping := range result.IPMappings {
			if mapping == nil || mapping.IP == "" {
				continue
			}
			if mapping.Err != "" {
				asnErrs = append(asnErrs, mapping.Err)
			}
			rootsForIP := setToSlice(pv.IPRoots[mapping.IP])
			if len(rootsForIP) == 0 && len(pv.Roots) == 1 {
				rootsForIP = setToSlice(pv.Roots)
			}
			if len(rootsForIP) == 0 {
				rootsForIP = []string{""}
			}
			for _, root := range rootsForIP {
				a := models.NewAsset().WithIP(mapping.IP).WithSource("asn")
				if root != "" {
					a.WithDomain(root).WithHost(mapping.IP)
				}
				a.Tags = append(a.Tags, "auto-active", "asn-mapping")
				a.ASN = strconv.Itoa(mapping.ASN)
				a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
				a.Raw = map[string]string{
					"prefix":         mapping.Prefix,
					"mapping_source": mapping.Source,
					"error":          mapping.Err,
					"dedup_key":      hiddenAssetKey("asn", root, mapping.IP, strconv.Itoa(mapping.ASN), mapping.Prefix),
				}
				extra = append(extra, a)
				asnCount++
			}
		}
		errMsg := joinHiddenErrors(asnErrs)
		if errMsg == "" {
			errMsg = contextErrorString(ctx)
		}
		emit("asn", "batch", "done", asnCount, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("asn", "batch"), "asn", "batch", fingerprint, asnCount, errMsg, extra[asnStageStart:])
	} else {
		errMsg := contextErrorString(ctx)
		emit("asn", "batch", "done", asnCount, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("asn", "batch"), "asn", "batch", fingerprint, asnCount, errMsg, extra[asnStageStart:])
	}

	return extra
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if a < b {
		return a
	}
	return b
}

func hiddenAssetKey(parts ...string) string {
	clean := make([]string, 0, len(parts))
	for _, part := range parts {
		clean = append(clean, strings.ToLower(strings.TrimSpace(part)))
	}
	return strings.Join(clean, "|")
}

func copyMetadataRaw(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		if len(value) > maxHiddenRawValueBytes {
			value = value[:maxHiddenRawValueBytes] + "...[truncated]"
		}
		out[key] = value
	}
	return out
}

func joinHiddenErrors(in []string) string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, errMsg := range in {
		errMsg = strings.TrimSpace(errMsg)
		if errMsg == "" {
			continue
		}
		if _, ok := seen[errMsg]; ok {
			continue
		}
		seen[errMsg] = struct{}{}
		out = append(out, errMsg)
		if len(out) >= 3 {
			break
		}
	}
	return strings.Join(out, "; ")
}

func contextErrorString(ctx context.Context) string {
	if ctx == nil || ctx.Err() == nil {
		return ""
	}
	return ctx.Err().Error()
}

// runAutoActiveChain runs the full chain on the supplied pivots. Emits
// progress events into entry, returns the newly discovered assets (caller
// merges them into rawAll before dedup/save).
func (s *server) runAutoActiveChain(ctx context.Context, entry *runEntry, pv chainPivots, conc, timeoutSec int, fingerprint, onlyStage, onlyTarget string) []*models.Asset {
	var allowURL func(string) bool
	if entry.ProjectID > 0 {
		scopes, err := core.ListProjectScopes(entry.ProjectID)
		if err != nil {
			entry.appendEvent(runner.SourceEvent{Source: "active-scope", Phase: "done", Err: err.Error()})
			return nil
		}
		pv, allowURL = scopeChainPivots(pv, entry.Targets, scopes)
	}
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	var extra []*models.Asset
	completedStages := s.loadStageCheckpoint(entry.ID)
	emit := func(name, target, phase string, count int, dur time.Duration, errMsg string) {
		entry.appendEvent(runner.SourceEvent{
			Source: name + "[" + target + "]", Phase: phase,
			Count: count, Dur: dur, Err: errMsg,
		})
	}
	setCur := func(s string) {
		entry.mu.Lock()
		entry.CurrentTarget = s
		entry.mu.Unlock()
	}
	stageEnabled := func(stage, target string) bool {
		return activeStageMatches(onlyStage, onlyTarget, stage, target)
	}
	stageSkipped := func(stage, target string, stageFP string) bool {
		return activeStageCanSkip(completedStages, onlyStage, onlyTarget, stage, target, stageFP)
	}
	checkpointCount := func(stage, target string) int {
		return completedStages[activeStageKey(stage, target)].Count
	}

	// Live set of hosts that grows across stages. portscan, subbrute, and the
	// SAN-extraction stage all push new entries into here. Anything in
	// `hosts` ends up probed by some httpx pass.
	hosts := map[string]struct{}{}
	for h := range pv.Hosts {
		hosts[h] = struct{}{}
	}

	// ---- 1) subbrute per root (always run; never skipped for speed) ----
	roots := setToSlice(pv.Roots)
	if entry.Request.DNSBrute && onlyStage != "subbrute" {
		roots = nil
	}
	if len(roots) > chainMaxRootsForBrute {
		log.Printf("[chain] subbrute capped at %d/%d roots (raise chainMaxRootsForBrute if needed)", chainMaxRootsForBrute, len(roots))
		roots = roots[:chainMaxRootsForBrute]
	}
	for _, root := range roots {
		if !stageEnabled("subbrute", root) {
			continue
		}
		stageFP := activeStageFingerprint(fingerprint, "subbrute", []string{root})
		if stageSkipped("subbrute", root, stageFP) {
			emit("subbrute", root, "start", 0, 0, "")
			emit("subbrute", root, "done", checkpointCount("subbrute", root), 0, "")
			continue
		}
		if ctx.Err() != nil {
			break
		}
		stageStart := len(extra)
		setCur("subbrute:" + root)
		emit("subbrute", root, "start", 0, 0, "")
		t0 := time.Now()
		brute := subdomain.New(subdomain.Config{
			Resolvers:         chainDNSServers(ctx),
			UseSystemResolver: len(chainDNSServers(ctx)) == 0,
			Concurrency:       clampConc(conc, 1, 500),
			Timeout:           time.Duration(maxIntS(timeoutSec, 30)) * time.Second,
			IncludeRoot:       true,
		})
		res, berr := brute.Run(ctx, root, nil)
		errStr := ""
		if berr != nil {
			errStr = berr.Error()
		}
		emit("subbrute", root, "done", len(res), time.Since(t0), errStr)
		for _, sub := range res {
			if sub == nil {
				continue
			}
			a := sub.ToAsset()
			a.Tags = append(a.Tags, "auto-active")
			extra = append(extra, a)
			if sub.Name != "" && chainScopeURL(allowURL, sub.Name) {
				hosts[strings.ToLower(sub.Name)] = struct{}{}
			}
		}
		s.saveStageCheckpoint(entry, activeStageKey("subbrute", root), "subbrute", root, stageFP, len(res), errStr, extra[stageStart:])
	}

	// Hidden infrastructure metadata is collected before port scanning. The
	// resulting CDN/ASN/DNS/registration records are scoped metadata only; they
	// do not expand the portscan input set in this run.
	extra = append(extra, s.runHiddenAssetStages(ctx, entry, pv, hosts, conc, timeoutSec, fingerprint, onlyStage, onlyTarget, completedStages)...)

	// ---- 2) portscan on collected IPs (always emits start/done) ----
	// Adaptive preset: ≤2 IPs → "all" (full 65535), otherwise "top1000".
	{
		if !stageEnabled("portscan", "batch") {
			goto afterPortscan
		}
		// 端口扫描默认关闭：仪表盘"端口扫描"复选框默认不勾（Request.PortScan=false）时
		// 跳过 portscan 阶段——它是主动链里最慢的一环，且目标无公网 IP 时纯空跑。
		// onlyStage=="portscan" 表示用户在显式重试该单阶段，此时无视开关照常执行。
		if !entry.Request.PortScan && strings.TrimSpace(onlyStage) == "" {
			goto afterPortscan
		}
		stageFP := activeStageFingerprint(fingerprint, "portscan", setToSlice(pv.IPs))
		if stageSkipped("portscan", "batch", stageFP) {
			emit("portscan", "batch", "start", 0, 0, "")
			emit("portscan", "batch", "done", checkpointCount("portscan", "batch"), 0, "")
			goto afterPortscan
		}
		setCur("portscan")
		emit("portscan", "batch", "start", 0, 0, "")
		t0 := time.Now()
		open := 0
		errStr := ""
		stageKey := activeStageKey("portscan", "batch")
		resumeState := completedStages[stageKey]
		checkpointAssets := s.loadStageCheckpointAssets(entry.ID, stageKey)
		for _, asset := range checkpointAssets {
			if asset == nil || asset.Port <= 0 {
				continue
			}
			host := asset.IP
			if host == "" {
				host = asset.Host
			}
			if host != "" {
				hosts[fmt.Sprintf("%s:%d", host, asset.Port)] = struct{}{}
			}
		}
		completedKeys := loadPortscanResumeKeys(resumeState)
		completedKeySet := make(map[string]struct{}, len(completedKeys))
		for _, key := range completedKeys {
			completedKeySet[key] = struct{}{}
		}
		checkpointProgress := portscanCheckpointProgress{CompletedKeys: completedKeys}
		if len(pv.IPs) > 0 && ctx.Err() == nil {
			ips := setToSlice(pv.IPs)
			if len(ips) > chainMaxIPsForScan {
				log.Printf("[chain] portscan capped at %d/%d IPs", chainMaxIPsForScan, len(ips))
				ips = ips[:chainMaxIPsForScan]
			}
			// 大批量目标先探活再深扫：先用 top100 短超时挑出 TCP 栈有响应的
			// 主机，只对存活主机跑 top1000 深扫，避免在成片枚举出的死 IP 上
			// 白等超时。目标数少（≤阈值）时直接深扫，不做前置探活。
			scanIPs := ips
			if len(ips) > chainDiscoveryThreshold && ctx.Err() == nil {
				alive := discoverAliveIPs(ctx, ips, conc)
				log.Printf("[chain] portscan 存活探测(top100)：%d/%d 主机存活，仅对存活做深扫", len(alive), len(ips))
				scanIPs = alive
			}
			if len(scanIPs) > 0 {
				preset := adaptivePortPreset(len(scanIPs))
				sc := portscan.New(portscan.Config{
					PortPreset:          preset,
					Protocol:            "tcp",
					Concurrency:         clampConc(conc, 1, 2000),
					AdaptiveConcurrency: true,
					Timeout:             1500 * time.Millisecond,
					RetryTimeout:        1500 * time.Millisecond,
					GrabBanner:          true,
					BannerTimeout:       2 * time.Second,
					BannerMaxBytes:      512,
					ServiceDetection:    true,
					OSFingerprint:       true,
					ResumeKeys:          completedKeys,
				})
				report, perr := sc.RunReport(ctx, scanIPs, func(ev portscan.ProgressEvent) {
					checkpointProgress.Stats = ev.Stats
					if portscanResultCanResume(ev.Result) {
						key := strings.ToLower(fmt.Sprintf("%s|%s|%d", ev.Result.Transport, strings.Trim(ev.Result.IP, "[]"), ev.Result.Port))
						if _, exists := completedKeySet[key]; !exists {
							completedKeySet[key] = struct{}{}
							checkpointProgress.CompletedKeys = append(checkpointProgress.CompletedKeys, key)
						}
					}
					if ev.Result != nil && ev.Result.State == portscan.StateOpen {
						a := ev.Result.ToAsset()
						a.Port = ev.Result.Port
						a.Service = ev.Result.Service
						a.Tags = append(a.Tags, "auto-active")
						extra = append(extra, a)
						checkpointAssets = append(checkpointAssets, a)
						host := ev.Result.IP
						if host == "" {
							host = ev.Result.Target
						}
						hosts[fmt.Sprintf("%s:%d", host, ev.Result.Port)] = struct{}{}
					}
					if ev.Done%256 == 0 {
						s.savePortscanProgressCheckpoint(entry, stageKey, "batch", stageFP, checkpointProgress, checkpointAssets, "", "")
					}
				})
				if perr != nil {
					errStr = perr.Error()
				}
				if report != nil {
					open = len(checkpointAssets)
					checkpointProgress.Stats = report.Stats
					if errStr == "" && (report.Stats.Timeout+report.Stats.Filtered+report.Stats.Reset+report.Stats.Errors+report.Stats.OpenFiltered) > 0 {
						errStr = fmt.Sprintf("portscan incomplete: timeout=%d filtered=%d reset=%d error=%d open|filtered=%d", report.Stats.Timeout, report.Stats.Filtered, report.Stats.Reset, report.Stats.Errors, report.Stats.OpenFiltered)
					}
				}
			}
		}
		if errStr == "" {
			errStr = contextErrorString(ctx)
		}
		emit("portscan", "batch", "done", open, time.Since(t0), errStr)
		finalStatus := "success"
		if errStr != "" {
			finalStatus = "error"
		} else if open == 0 {
			finalStatus = "empty"
		}
		s.savePortscanProgressCheckpoint(entry, stageKey, "portscan", stageFP, checkpointProgress, checkpointAssets, finalStatus, errStr)
	}
afterPortscan:

	// ---- 3) httpx pass 1: every host + every URL + every portscan IP:port ----
	// We do NOT filter by "web-looking" ports — completeness over speed.
	var aliveURLs []string
	aliveURLSeen := make(map[string]struct{})
	addAliveURL := func(raw string) {
		if !chainScopeURL(allowURL, raw) {
			return
		}
		aliveURLs = appendUniqueHTTPURL(aliveURLs, aliveURLSeen, raw)
	}
	{
		inputSet := map[string]struct{}{}
		for h := range hosts {
			if chainScopeURL(allowURL, h) {
				inputSet[h] = struct{}{}
			}
		}
		for u := range pv.URLs {
			inputSet[u] = struct{}{}
		}
		inputs := setToSlice(inputSet)
		stageFP := activeStageFingerprint(fingerprint, "httpx", inputs)
		if !stageEnabled("httpx", "batch") {
			goto afterHTTPX
		}
		if stageSkipped("httpx", "batch", stageFP) {
			// On recovery, the checkpoint aggregate already contains the old
			// httpx assets. Rehydrate the final response URLs for downstream
			// webmeta and explicit JS-stage retries. Older checkpoints may not
			// have retained stage assets, so keep the previous pivot fallback.
			recovered := 0
			for _, asset := range s.loadStageCheckpointAssets(entry.ID, activeStageKey("httpx", "batch")) {
				if u := httpCheckpointAliveURL(asset); u != "" {
					addAliveURL(u)
					recovered++
				}
			}
			if recovered == 0 {
				for u := range pv.URLs {
					addAliveURL(u)
				}
			}
			emit("httpx", "batch", "start", 0, 0, "")
			emit("httpx", "batch", "done", checkpointCount("httpx", "batch"), 0, "")
			goto afterHTTPX
		}
		stageStart := len(extra)
		setCur("httpx")
		emit("httpx", "batch", "start", 0, 0, "")
		t0 := time.Now()
		if len(inputs) > chainMaxHTTPXInputs {
			log.Printf("[chain] httpx inputs capped at %d/%d", chainMaxHTTPXInputs, len(inputs))
			inputs = inputs[:chainMaxHTTPXInputs]
		}
		alive := 0
		if len(inputs) > 0 && ctx.Err() == nil {
			pr := httpx.New(httpx.Config{
				AllowURL:        allowURL,
				VEOFingerprint:  entry.Request.VEOFingerprint,
				Concurrency:     clampConc(conc, 1, 500),
				Timeout:         8 * time.Second,
				FollowRedirects: true,
				SchemesAuto:     true,
				FetchFavicon:    true,
				ResolveDNS:      true,
			})
			results := pr.Run(ctx, inputs, func(done, total int, _ *httpx.Result) { setCur(fmt.Sprintf("httpx %d/%d", done, total)) })
			for _, hr := range results {
				if hr == nil {
					continue
				}
				if u := httpResultAliveURL(hr); u != "" {
					alive++
					a := hr.ToAsset()
					a.Tags = append(a.Tags, "auto-active")
					if hr.JSCandidate {
						a.Tags = append(a.Tags, "js-candidate")
					}
					extra = append(extra, a)
					addAliveURL(u)
				}
			}
		}
		errMsg := contextErrorString(ctx)
		emit("httpx", "batch", "done", alive, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("httpx", "batch"), "httpx", "batch", stageFP, alive, errMsg, extra[stageStart:])
	}
afterHTTPX:

	// ---- 4) tlscert (live TLS + favicon) + mine SANs (always emits) ----
	sanNew := map[string]struct{}{} // SAN-discovered hosts not in `hosts` yet
	addPivotSANs := func() {
		for san := range pv.SANs {
			// Certificate assets from a previous process are already included in
			// `hosts`, so membership cannot tell whether this SAN was probed by
			// the dedicated reprobe stage. Rehydration deliberately includes all
			// SANs; the input fingerprint keeps this recovery deterministic.
			sanNew[san] = struct{}{}
		}
	}
	{
		stageFP := activeStageFingerprint(fingerprint, "tlscert", setToSlice(hosts))
		if !stageEnabled("tlscert", "batch") {
			addPivotSANs()
			goto afterTLS
		}
		if stageSkipped("tlscert", "batch", stageFP) {
			addPivotSANs()
			emit("tlscert", "batch", "start", 0, 0, "")
			emit("tlscert", "batch", "done", checkpointCount("tlscert", "batch"), 0, "")
			goto afterTLS
		}
		stageStart := len(extra)
		setCur("tlscert")
		emit("tlscert", "batch", "start", 0, 0, "")
		t0 := time.Now()
		if len(hosts) == 0 || ctx.Err() != nil {
			emit("tlscert", "batch", "done", 0, time.Since(t0), "")
			goto afterTLS
		}
		tlsTargets := setToSlice(hosts)
		if len(tlsTargets) > chainMaxTLSTargets {
			log.Printf("[chain] tlscert capped at %d/%d hosts", chainMaxTLSTargets, len(tlsTargets))
			tlsTargets = tlsTargets[:chainMaxTLSTargets]
		}
		cr := tlscert.Run(ctx, tlscert.Config{
			AllowURL:    allowURL,
			Targets:     tlsTargets,
			DoLiveTLS:   true,
			DoFavicon:   true,
			DoCrtSh:     false, // crt.sh is heavily rate-limited; we lean on cert SANs we hit live + CT from passive sources
			Concurrency: clampConc(conc, 1, 64),
			TLSTimeout:  6 * time.Second,
			HTTPTimeout: 10 * time.Second,
		})
		errMsg := contextErrorString(ctx)
		emit("tlscert", "batch", "done",
			cr.Stats.CertsOK+cr.Stats.FaviconsHashed, time.Since(t0), errMsg)
		for _, c := range cr.Certs {
			if c == nil || c.Err != "" || c.SHA256 == "" {
				continue
			}
			a := models.NewAsset()
			a.Host = c.Host
			a.Domain = c.Host
			if c.Port != "" {
				if p, err := strconv.Atoi(c.Port); err == nil {
					a.Port = p
				}
			}
			a.Protocol = "https"
			a.CertSubject = c.Subject
			a.CertIssuer = c.Issuer
			a.CertDomains = c.SANs
			a.Source = "tlscert"
			a.Tags = append(a.Tags, "auto-active")
			a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
			a.Raw = map[string]string{"cert_sha256": c.SHA256, "cert_cn": c.SubjectCN}
			extra = append(extra, a)
			// Pull SAN siblings into the chain's discovery set.
			for _, san := range c.SANs {
				san = strings.ToLower(strings.TrimSpace(san))
				san = strings.TrimPrefix(san, "*.")
				san = strings.Trim(san, ".")
				if san == "" || !strings.Contains(san, ".") || !chainScopeURL(allowURL, san) {
					continue
				}
				if _, already := hosts[san]; already {
					continue
				}
				if _, already := sanNew[san]; already {
					continue
				}
				sanNew[san] = struct{}{}
			}
		}
		for _, fv := range cr.Favicons {
			if fv == nil || fv.Err != "" || fv.MMH3 == 0 {
				continue
			}
			a := models.NewAsset()
			a.URL = fv.URL
			if pu, err := neturl.Parse(fv.URL); err == nil {
				a.Host = pu.Hostname()
				a.Domain = pu.Hostname()
				a.Protocol = pu.Scheme
			}
			a.FaviconHash = strconv.FormatInt(int64(fv.MMH3), 10)
			a.Source = "tlscert_favicon"
			a.Tags = append(a.Tags, "auto-active", "favicon")
			a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
			extra = append(extra, a)
		}
		s.saveStageCheckpoint(entry, activeStageKey("tlscert", "batch"), "tlscert", "batch", stageFP, len(extra)-stageStart, errMsg, extra[stageStart:])
	}
afterTLS:

	// ---- 5) httpx pass 2: SAN-new hosts (so SAN siblings reach webmeta) ----
	// This recovers admin aliases that passive + subbrute missed but the cert
	// SAN list revealed.
	if len(sanNew) > 0 && ctx.Err() == nil {
		stageFP := activeStageFingerprint(fingerprint, "httpx_san", setToSlice(sanNew))
		if !stageEnabled("httpx_san", "batch") {
			goto afterHTTPXSAN
		}
		if stageSkipped("httpx_san", "batch", stageFP) {
			for _, asset := range s.loadStageCheckpointAssets(entry.ID, activeStageKey("httpx_san", "batch")) {
				if u := httpCheckpointAliveURL(asset); u != "" {
					addAliveURL(u)
				}
			}
			emit("httpx_san", "batch", "start", 0, 0, "")
			emit("httpx_san", "batch", "done", checkpointCount("httpx_san", "batch"), 0, "")
			goto afterHTTPXSAN
		}
		stageStart := len(extra)
		setCur("httpx-san")
		emit("httpx_san", "batch", "start", 0, 0, "")
		t0 := time.Now()
		inputs := setToSlice(sanNew)
		if len(inputs) > chainMaxSANReprobe {
			log.Printf("[chain] httpx_san capped at %d/%d SANs", chainMaxSANReprobe, len(inputs))
			inputs = inputs[:chainMaxSANReprobe]
		}
		pr := httpx.New(httpx.Config{
			AllowURL:        allowURL,
			VEOFingerprint:  entry.Request.VEOFingerprint,
			Concurrency:     clampConc(conc, 1, 500),
			Timeout:         8 * time.Second,
			FollowRedirects: true,
			SchemesAuto:     true,
			FetchFavicon:    true,
			ResolveDNS:      true,
		})
		results := pr.Run(ctx, inputs, nil)
		alive := 0
		for _, hr := range results {
			if hr == nil {
				continue
			}
			// Always promote SAN-new hosts as assets, even when dead, so the
			// user sees the certificate-revealed siblings.
			a := hr.ToAsset()
			a.Tags = append(a.Tags, "auto-active", "san")
			if hr.JSCandidate {
				a.Tags = append(a.Tags, "js-candidate")
			}
			extra = append(extra, a)
			if u := httpResultAliveURL(hr); u != "" {
				alive++
				addAliveURL(u)
			}
		}
		errMsg := contextErrorString(ctx)
		emit("httpx_san", "batch", "done", alive, time.Since(t0), errMsg)
		// Merge SAN-new hosts into `hosts` for later stages (dnsadv takeover).
		for s := range sanNew {
			hosts[s] = struct{}{}
		}
		s.saveStageCheckpoint(entry, activeStageKey("httpx_san", "batch"), "httpx_san", "batch", stageFP, len(extra)-stageStart, errMsg, extra[stageStart:])
	} else {
		// Still emit start/done so progress bar accounting matches the plan.
		if stageEnabled("httpx_san", "batch") {
			stageFP := activeStageFingerprint(fingerprint, "httpx_san", nil)
			if stageSkipped("httpx_san", "batch", stageFP) {
				emit("httpx_san", "batch", "start", 0, 0, "")
				emit("httpx_san", "batch", "done", checkpointCount("httpx_san", "batch"), 0, "")
				goto afterHTTPXSAN
			}
			emit("httpx_san", "batch", "start", 0, 0, "")
			emit("httpx_san", "batch", "done", 0, 0, "")
			s.saveStageCheckpoint(entry, activeStageKey("httpx_san", "batch"), "httpx_san", "batch", stageFP, 0, "", nil)
		}
	}
afterHTTPXSAN:

	// ---- 6) webmeta on the full alive set ----
	{
		stageFP := activeStageFingerprint(fingerprint, "webmeta", aliveURLs)
		if !stageEnabled("webmeta", "batch") {
			goto afterWebmeta
		}
		if stageSkipped("webmeta", "batch", stageFP) {
			emit("webmeta", "batch", "start", 0, 0, "")
			emit("webmeta", "batch", "done", checkpointCount("webmeta", "batch"), 0, "")
			goto afterWebmeta
		}
		stageStart := len(extra)
		setCur("webmeta")
		emit("webmeta", "batch", "start", 0, 0, "")
		t0 := time.Now()
		ok := 0
		if len(aliveURLs) > 0 && ctx.Err() == nil {
			wm := webmeta.Collect(ctx, webmeta.Config{
				AllowURL:        allowURL,
				Targets:         aliveURLs,
				Concurrency:     clampConc(conc, 1, 32),
				Timeout:         8 * time.Second,
				FetchRobots:     true,
				FetchSitemap:    true,
				FollowRedirects: true,
				TryHTTPFallback: true,
				SkipTLSVerify:   true,
			})
			ok = wm.Stats.OK
			for _, rep := range wm.Reports {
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
				a.Tags = append(a.Tags, "auto-active")
				a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
				extra = append(extra, a)
			}
		}
		errMsg := contextErrorString(ctx)
		emit("webmeta", "batch", "done", ok, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("webmeta", "batch"), "webmeta", "batch", stageFP, len(extra)-stageStart, errMsg, extra[stageStart:])
	}
afterWebmeta:

	// ---- 7) dnsadv per root (AXFR + takeover, with full sub list) ----
	dnsRoots := setToSlice(pv.Roots)
	if len(dnsRoots) > chainMaxRootsForDNS {
		log.Printf("[chain] dnsadv capped at %d/%d roots", chainMaxRootsForDNS, len(dnsRoots))
		dnsRoots = dnsRoots[:chainMaxRootsForDNS]
	}
	for _, root := range dnsRoots {
		if !stageEnabled("dnsadv", root) {
			continue
		}
		stageFP := activeStageFingerprint(fingerprint, "dnsadv", []string{root})
		if stageSkipped("dnsadv", root, stageFP) {
			emit("dnsadv", root, "start", 0, 0, "")
			emit("dnsadv", root, "done", checkpointCount("dnsadv", root), 0, "")
			continue
		}
		stageStart := len(extra)
		if ctx.Err() != nil {
			break
		}
		setCur("dnsadv:" + root)
		emit("dnsadv", root, "start", 0, 0, "")
		t0 := time.Now()
		var subsForRoot []string
		dotRoot := "." + root
		for h := range hosts {
			// Skip IP:port combos and non-bare hostnames; takeover wants FQDNs.
			if strings.Contains(h, ":") || isIPLiteral(h) {
				continue
			}
			if h == root || strings.HasSuffix(h, dotRoot) {
				subsForRoot = append(subsForRoot, h)
			}
		}
		scanner := dnsadv.New(dnsadv.Config{
			Mode:                chainDNSAdvMode(),
			AXFRTimeout:         8 * time.Second,
			Resolvers:           chainDNSServers(ctx),
			UseSystemResolver:   len(chainDNSServers(ctx)) == 0,
			TakeoverConcurrency: clampConc(conc, 1, 100),
			TakeoverHTTPTimeout: 6 * time.Second,
		})
		result := scanner.Scan(ctx, root, subsForRoot)
		axfrSuccess := 0
		for _, ax := range result.AXFR {
			if ax != nil && ax.Success {
				axfrSuccess++
				// Surface AXFR records as assets so the operator can see the
				// leaked zone hosts straight in the table.
				for _, rec := range ax.Records {
					a := models.NewAsset()
					a.Domain = root
					a.Host = root
					a.Source = "dnsadv_axfr"
					a.Tags = append(a.Tags, "auto-active", "axfr")
					a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
					a.Raw = map[string]string{"axfr_record": rec, "ns": ax.NameServer}
					extra = append(extra, a)
				}
			}
		}
		takeovers := 0
		var dnsErrs []string
		for _, tr := range result.Takeovers {
			if tr == nil {
				continue
			}
			if tr.Err != "" {
				dnsErrs = append(dnsErrs, tr.Err)
			}
			if a := tr.ToAsset(); a != nil {
				a.Tags = append(a.Tags, "auto-active")
				extra = append(extra, a)
				takeovers++
			}
		}
		for _, ax := range result.AXFR {
			if ax != nil && ax.Err != "" {
				dnsErrs = append(dnsErrs, ax.Err)
			}
		}
		errMsg := joinHiddenErrors(dnsErrs)
		emit("dnsadv", root, "done", axfrSuccess+takeovers, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("dnsadv", root), "dnsadv", root, stageFP, len(extra)-stageStart, errMsg, extra[stageStart:])
	}

	// ---- 8) jscrawl on alive URLs ----
	{
		// Kept only for backward-compatible explicit stage retries. Normal
		// active runs leave JS collection to /api/js-intel/run.
		if !strings.EqualFold(strings.TrimSpace(onlyStage), "jscrawl") {
			goto afterJSCrawl
		}
		stageFP := activeStageFingerprint(fingerprint, "jscrawl", aliveURLs)
		if !stageEnabled("jscrawl", "batch") {
			goto afterJSCrawl
		}
		if stageSkipped("jscrawl", "batch", stageFP) {
			emit("jscrawl", "batch", "start", 0, 0, "")
			emit("jscrawl", "batch", "done", checkpointCount("jscrawl", "batch"), 0, "")
			goto afterJSCrawl
		}
		stageStart := len(extra)
		setCur("jscrawl")
		emit("jscrawl", "batch", "start", 0, 0, "")
		t0 := time.Now()
		found := 0
		if len(aliveURLs) > 0 && ctx.Err() == nil {
			seeds := uniqStringList(aliveURLs)
			// 在主动链路里默认开启 katana-class 三件套：
			//   KnownFiles      = robots.txt / sitemap.xml 自动种子收割
			//   FetchSourceMaps = .js.map -> 还原原始源码 + 扫密钥
			//   ExtractForms    = <form> 抽取登录入口和参数
			// 这些都是低成本、高情报密度的扩展，符合"宁慢勿丢"的链路哲学。
			jsCfg := jscrawl.Config{
				Seeds:           seeds,
				Concurrency:     clampConc(conc, 1, 32),
				Timeout:         12 * time.Second,
				SameHostOnly:    true,
				FollowRedirects: true,
				KnownFiles:      true,
				FetchSourceMaps: true,
				ExtractForms:    true,
				MaxRetries:      1,
			}
			s.prepareHaECrawl(ctx, &jsCfg)
			cr := jscrawl.Crawl(ctx, jsCfg)
			projectName := ""
			if entry.ProjectID > 0 {
				if project, err := core.GetProject(entry.ProjectID); err == nil {
					projectName = project.Name
				}
			}
			s.ingestAssetX(hae.IngestRequest{
				Vendor: projectName,
				Task: assetXTask("ghost-js-chain-"+entry.ID, "JavaScript intelligence compatibility stage", strings.Join(seeds, ","), "done", len(cr.Pages), map[string]any{
					"ghost_project_id": entry.ProjectID,
					"ghost_run_id":     entry.ID,
					"entrypoint":       "active-chain-compatibility",
				}),
				Assets: jsAssetsForAssetX(cr, time.Now().UTC()),
			})
			s.reportHaECrawl(cr, map[string]any{
				"ghost_run_id": entry.ID,
				"entrypoint":   "active-chain",
			})
			for _, ep := range cr.Endpoints {
				if ep == "" {
					continue
				}
				a := models.NewAsset()
				a.URL = ep
				a.Source = "jscrawl_endpoint"
				a.Tags = append(a.Tags, "auto-active", "endpoint")
				a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
				extra = append(extra, a)
				found++
			}
			for _, sec := range cr.Secrets {
				if sec == nil {
					continue
				}
				a := models.NewAsset()
				a.Source = "jscrawl_secret"
				a.Tags = append(a.Tags, "auto-active", "secret", sec.Rule)
				a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
				a.Raw = map[string]string{
					"rule":     sec.Rule,
					"value":    sec.Value,
					"severity": sec.Severity,
				}
				extra = append(extra, a)
				found++
			}
			// 把 form 也作为资产沉淀：每个 form 转一条 URL 资产，附带 method/inputs 元数据。
			// 用途：登录端点发现、参数挖掘种子。
			for _, f := range cr.Forms {
				if f == nil || f.Action == "" {
					continue
				}
				a := models.NewAsset()
				a.URL = f.Action
				a.Source = "jscrawl_form"
				a.Tags = append(a.Tags, "auto-active", "form", strings.ToLower(f.Method))
				a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
				names := make([]string, 0, len(f.Inputs))
				for _, in := range f.Inputs {
					if in != nil && in.Name != "" {
						names = append(names, in.Name)
					}
				}
				a.Raw = map[string]string{
					"method":  f.Method,
					"page":    f.URL,
					"inputs":  strings.Join(names, ","),
					"enctype": f.EncType,
				}
				extra = append(extra, a)
				found++
			}
			// WebSocket endpoints 单独沉淀（区分于 HTTP endpoints）。
			for _, ws := range cr.WebSockets {
				if ws == "" {
					continue
				}
				a := models.NewAsset()
				a.URL = ws
				a.Source = "jscrawl_ws"
				a.Tags = append(a.Tags, "auto-active", "websocket")
				a.UpdateTime = time.Now().UTC().Format(time.RFC3339)
				extra = append(extra, a)
				found++
			}
		}
		errMsg := contextErrorString(ctx)
		emit("jscrawl", "batch", "done", found, time.Since(t0), errMsg)
		s.saveStageCheckpoint(entry, activeStageKey("jscrawl", "batch"), "jscrawl", "batch", stageFP, len(extra)-stageStart, errMsg, extra[stageStart:])
	}
afterJSCrawl:

	log.Printf("[run] auto-active chain finished, +%d assets (roots=%d ips=%d hosts=%d urls=%d alive=%d san_new=%d)",
		len(extra), len(pv.Roots), len(pv.IPs), len(pv.Hosts), len(pv.URLs), len(aliveURLs), len(sanNew))
	return extra
}

// uniqStringList returns a stable deduped copy of in.
func uniqStringList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// httpResultAliveURL keeps the httpx definition of alive deliberately broad:
// any standard 1xx-5xx HTTP status means the remote service responded. FinalURL is
// preferred so redirects seed downstream collectors at their resolved page.
func httpResultAliveURL(result *httpx.Result) string {
	if result == nil || result.Status < 100 || result.Status > 599 {
		return ""
	}
	if finalURL := validHTTPURL(result.FinalURL); finalURL != "" {
		return finalURL
	}
	return validHTTPURL(result.URL)
}

// httpCheckpointAliveURL applies the same standard-status rule when an httpx
// stage is resumed from persisted assets. This is important for the SAN pass,
// whose checkpoint also contains certificate-discovered hosts that did not
// return an HTTP response.
func httpCheckpointAliveURL(asset *models.Asset) string {
	if asset == nil || asset.Raw == nil {
		return ""
	}
	status, err := strconv.Atoi(strings.TrimSpace(asset.Raw["status"]))
	if err != nil || status < 100 || status > 599 {
		return ""
	}
	return validHTTPURL(asset.URL)
}

func validHTTPURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := neturl.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func appendUniqueHTTPURL(urls []string, seen map[string]struct{}, raw string) []string {
	u := validHTTPURL(raw)
	if u == "" {
		return urls
	}
	if _, ok := seen[u]; ok {
		return urls
	}
	seen[u] = struct{}{}
	return append(urls, u)
}
