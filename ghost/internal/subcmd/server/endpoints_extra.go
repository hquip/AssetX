// 额外的 dashboard 后端端点：
//
//	GET  /api/export        ?id=&fmt=xlsx|csv|json   下载结果
//	POST /api/dedup_preview ?id=                     运行所有策略对比
//	POST /api/dedup_apply   ?id=&strategy=           应用策略覆盖 runStore 里的 Assets
//	GET  /api/analyze       ?id=                     根域归集 + 地理/ASN 排行
//
// 这些都不需要落库，只读 / 改 runStore 内存条目。
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"

	enscansource "github.com/hquip/agent_ai/pkg/enscan/source"

	"github.com/hquip/agent_ai/pkg/core"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/runner"
)

// ----------------------------------------------------------------------------
// /api/export
// ----------------------------------------------------------------------------

func (s *server) handleExport(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	fmtType := strings.ToLower(r.URL.Query().Get("fmt"))
	if fmtType == "" {
		fmtType = "xlsx"
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	assets := e.snapshotAssets()
	safeTarget := sanitizeFilename(e.Target)
	if safeTarget == "" {
		safeTarget = "assets"
	}
	switch fmtType {
	case "xlsx":
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.xlsx"`, safeTarget))
		if err := core.WriteXLSXReport(assets, w); err != nil {
			writeError(w, 500, "xlsx: "+err.Error())
		}
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.csv"`, safeTarget))
		_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF}) // BOM for Excel
		writeAssetsCSV(w, assets)
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, safeTarget))
		_ = json.NewEncoder(w).Encode(assets)
	default:
		writeError(w, 400, "unsupported fmt: "+fmtType)
	}
}

func sanitizeFilename(s string) string {
	bad := "[]:*?/\\<>|\""
	for _, c := range bad {
		s = strings.ReplaceAll(s, string(c), "_")
	}
	s = strings.TrimSpace(s)
	if len([]rune(s)) > 60 {
		r := []rune(s)
		s = string(r[:60])
	}
	return s
}

func writeAssetsCSV(w http.ResponseWriter, assets []*models.Asset) {
	cols := core.Columns
	// 头
	fmt.Fprintln(w, strings.Join(cols, ","))
	for _, a := range assets {
		row := a.ToDict()
		parts := make([]string, 0, len(cols))
		for _, c := range cols {
			// ToDict 删除了空字段：缺失键按空串输出，避免 fmt 打出 "<nil>"。
			v := ""
			if rv, ok := row[c]; ok {
				v = fmt.Sprintf("%v", rv)
			}
			parts = append(parts, csvEsc(v))
		}
		fmt.Fprintln(w, strings.Join(parts, ","))
	}
}

func csvEsc(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// ----------------------------------------------------------------------------
// /api/dedup_preview  &  /api/dedup_apply
// ----------------------------------------------------------------------------

type dedupStat struct {
	Strategy     string `json:"strategy"`
	TotalIn      int    `json:"total_in"`
	TotalOut     int    `json:"total_out"`
	Reduced      int    `json:"reduced"`
	MergedGroups int    `json:"merged_groups"`
	DroppedNoKey int    `json:"dropped_no_key"`
	ReducedPct   string `json:"reduced_pct"` // "99.3%"
}

type dedupPreviewResp struct {
	Current    string      `json:"current"`  // 当前选用策略
	Original   int         `json:"original"` // 原始堆条数（已含上次去重的 Assets 是这个值；前端可叠加 dropped 反推）
	After      int         `json:"after"`    // 当前 Assets 实际条数
	Strategies []dedupStat `json:"strategies"`
}

func (s *server) handleDedupPreview(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	// 预览统一基于 RawAssets（原始堆）；fallback 到 Assets 兼容老 entry
	raw := e.snapshotRawAssets()
	if raw == nil {
		raw = e.snapshotAssets()
	}
	raw = strictFilterEntryAssets(e, raw)
	if raw == nil {
		raw = []*models.Asset{}
	}
	strategies := []core.KeyStrategy{
		core.KeySmart, core.KeyIPPort, core.KeyIP, core.KeyDomain, core.KeyURL, core.KeyHostPort,
	}
	resp := dedupPreviewResp{
		Current:    string(core.KeySmart),
		Original:   len(raw),
		After:      len(e.snapshotAssets()),
		Strategies: make([]dedupStat, 0, len(strategies)),
	}
	for _, strat := range strategies {
		out, stats := core.DedupWithStats(raw, strat)
		pct := "0.0%"
		if stats.TotalIn > 0 {
			pct = fmt.Sprintf("%.1f%%", float64(stats.Reduced)/float64(stats.TotalIn)*100)
		}
		_ = out
		resp.Strategies = append(resp.Strategies, dedupStat{
			Strategy:     string(strat),
			TotalIn:      stats.TotalIn,
			TotalOut:     stats.TotalOut,
			Reduced:      stats.Reduced,
			MergedGroups: stats.MergedGroups,
			DroppedNoKey: stats.DroppedNoKey,
			ReducedPct:   pct,
		})
	}
	writeJSON(w, 200, resp)
}

func (s *server) handleDedupApply(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	strat := core.KeyStrategy(r.URL.Query().Get("strategy"))
	if strat == "" {
		strat = core.KeySmart
	}
	// 自定义字段（仅 strategy=custom 生效），既支持 query (?fields=host,port) 也支持 POST JSON body {fields:[...]}
	var customFields []string
	if strat == core.KeyCustom {
		if q := r.URL.Query().Get("fields"); q != "" {
			for _, f := range strings.Split(q, ",") {
				if f = strings.TrimSpace(f); f != "" {
					customFields = append(customFields, f)
				}
			}
		}
		if r.Body != nil && r.ContentLength != 0 {
			var body struct {
				Fields []string `json:"fields"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
				if len(body.Fields) > 0 {
					customFields = body.Fields
				}
			}
		}
		if len(customFields) == 0 {
			writeError(w, 400, "custom strategy requires non-empty fields[]")
			return
		}
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	// 切策略时从 RawAssets 重算，不会因为之前 apply 过激进策略而丢数据
	raw := e.snapshotRawAssets()
	if raw == nil {
		raw = e.snapshotAssets()
	}
	raw = strictFilterEntryAssets(e, raw)
	var (
		out   []*models.Asset
		stats core.DedupStats
	)
	if strat == core.KeyCustom {
		out, stats = core.DedupCustom(raw, customFields)
	} else {
		out, stats = core.DedupWithStats(raw, strat)
	}
	// Dedup is a view transformation, not a permission to widen the result.
	// Keep strict-mode filtering after every strategy so old/raw records cannot
	// reintroduce external cloud endpoints.
	out = strictFilterEntryAssets(e, out)
	e.mu.Lock()
	e.Assets = out
	e.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"strategy":      stats.Strategy,
		"total_in":      stats.TotalIn,
		"total_out":     stats.TotalOut,
		"reduced":       stats.Reduced,
		"merged_groups": stats.MergedGroups,
		"fields":        customFields,
	})
}

// ----------------------------------------------------------------------------
// /api/analyze  ——  根域归集 / 地理 / ASN 多维度分析
// ----------------------------------------------------------------------------

type analyzeRow struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
	Extra any    `json:"extra,omitempty"` // 根域：{sub_count,ip_count}
}

type analyzeResp struct {
	Roots     []analyzeRow `json:"roots"`     // 根域归集
	Countries []analyzeRow `json:"countries"` // 国家
	Cities    []analyzeRow `json:"cities"`    // 城市
	ASNs      []analyzeRow `json:"asns"`      // ASN 组织
	ISPs      []analyzeRow `json:"isps"`      // ISP
}

func (s *server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeError(w, 400, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, 404, "not found")
		return
	}
	assets := e.snapshotAssets()
	resp := analyzeResp{
		Roots:     buildRootDomainRows(assets),
		Countries: simpleCounts(assets, func(a *models.Asset) string { return a.Country }, 50),
		Cities:    simpleCounts(assets, func(a *models.Asset) string { return a.City }, 50),
		ASNs:      simpleCounts(assets, func(a *models.Asset) string { return a.Org }, 50),
		ISPs:      simpleCounts(assets, func(a *models.Asset) string { return a.ISP }, 50),
	}
	writeJSON(w, 200, resp)
}

// handleRetryStage reruns one active-chain stage without replaying passive
// sources or the rest of the active chain. Per-root stages accept an optional
// target; batch stages use the whole current pivot set.
func (s *server) handleRetryStage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	stage := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("stage")))
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	allowed := map[string]struct{}{
		"subbrute": {}, "portscan": {}, "httpx": {}, "tlscert": {},
		"httpx_san": {}, "webmeta": {}, "dnsadv": {}, "jscrawl": {},
		"dnsrecord": {}, "whoisrdap": {}, "cdninfo": {}, "asn": {},
	}
	if id == "" || stage == "" {
		writeError(w, http.StatusBadRequest, "id and stage required")
		return
	}
	if _, ok := allowed[stage]; !ok {
		writeError(w, http.StatusBadRequest, "unsupported stage: "+stage)
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	e.mu.Lock()
	if e.Status == "running" {
		e.mu.Unlock()
		writeError(w, http.StatusConflict, "run is still active")
		return
	}
	if e.retrying {
		e.mu.Unlock()
		writeError(w, http.StatusConflict, "another stage retry is running")
		return
	}
	e.retrying = true
	startEvent := len(e.Events)
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.retrying = false
		e.mu.Unlock()
	}()
	raw := e.snapshotRawAssets()
	if raw == nil {
		raw = e.snapshotAssets()
	}
	pv := extractChainPivots(e.Targets, raw)
	ctx, cancel := s.activeNetworkCtx(r, e.Request.Timeout, e.Request.Proxy)
	defer cancel()
	rcfg := s.buildRunnerConfig(e.Request.Sources, e.Request.Timeout)
	if e.Request.Concurrency > 0 {
		rcfg.MaxConcurrency = e.Request.Concurrency
	}
	if e.Request.Proxy != "" {
		rcfg.Proxy = e.Request.Proxy
	}
	rcfg.Active = e.Request.Active
	rcfg.PerSourceMax = e.Request.MaxAssets
	rcfg.PerSourceTimeout = e.Request.SrcTimeout
	runner.NormalizeNetworkPolicy(rcfg)
	fingerprint := runner.ConfigFingerprint(rcfg)
	if target != "" {
		batchStage := map[string]struct{}{
			"portscan": {}, "httpx": {}, "tlscert": {}, "httpx_san": {},
			"webmeta": {}, "jscrawl": {}, "cdninfo": {}, "asn": {},
		}
		if _, isBatch := batchStage[stage]; isBatch {
			target = "batch"
		}
	}
	more := s.runAutoActiveChain(ctx, e, pv, rcfg.MaxConcurrency, rcfg.Timeout, fingerprint, stage, target)
	raw = append(raw, more...)
	raw = strictFilterEntryAssets(e, raw)
	assets := dedupPreserveAssets(raw)
	var retryErrors []string
	for _, ev := range e.snapshotEvents()[startEvent:] {
		evStage, evTarget, ok := parseStageEventSource(ev.Source)
		if !ok || ev.Phase != "done" || evStage != stage || ev.Err == "" {
			continue
		}
		if target != "" && !strings.EqualFold(target, evTarget) {
			continue
		}
		retryErrors = append(retryErrors, ev.Err)
	}
	retryErr := joinHiddenErrors(retryErrors)
	if retryErr == "" {
		retryErr = contextErrorString(ctx)
	}
	status := "done"
	if retryErr != "" {
		status = "error"
	}
	e.mu.Lock()
	e.RawAssets = raw
	e.Assets = assets
	e.Status = status
	e.ErrMsg = retryErr
	e.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"id":          id,
		"stage":       stage,
		"target":      target,
		"count":       len(more),
		"total":       len(assets),
		"fingerprint": fingerprint,
		"status":      status,
		"error":       retryErr,
		"retryable":   retryErr != "",
	})
}

type stageStatusView struct {
	Stage       string `json:"stage"`
	Target      string `json:"target"`
	Status      string `json:"status"`
	Count       int    `json:"count"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
	Error       string `json:"error,omitempty"`
	Retryable   bool   `json:"retryable,omitempty"`
	Fingerprint string `json:"config_fingerprint,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

func stageViewKey(stage, target string) string {
	return strings.ToLower(strings.TrimSpace(stage)) + "\x00" + strings.ToLower(strings.TrimSpace(target))
}

func parseStageEventSource(raw string) (string, string, bool) {
	left := strings.IndexByte(raw, '[')
	if left <= 0 || !strings.HasSuffix(raw, "]") {
		return "", "", false
	}
	return strings.TrimSpace(raw[:left]), strings.TrimSpace(raw[left+1 : len(raw)-1]), true
}

func parseCheckpointStageKey(raw string) (string, string, bool) {
	if !strings.HasPrefix(raw, "active:") {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, "active:")
	sep := strings.IndexByte(rest, ':')
	if sep <= 0 {
		return "", "", false
	}
	return rest[:sep], rest[sep+1:], true
}

// handleStages returns a compact, scan-friendly stage view assembled from
// live events and persisted checkpoints. It is intentionally read-only so the
// dashboard can poll it independently from the high-volume event log.
func (s *server) handleStages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	views := make(map[string]stageStatusView)
	if s.dbReady {
		// 只读 StageStates，走 meta 读法避免把整轮资产拉进内存。
		if cp, err := core.LoadTaskCheckpointMeta(id); err == nil {
			for key, state := range cp.StageStates {
				stage, target, ok := parseCheckpointStageKey(key)
				if !ok {
					continue
				}
				status := state.Status
				if status == "" {
					status = "unknown"
				}
				views[stageViewKey(stage, target)] = stageStatusView{
					Stage: stage, Target: target, Status: status,
					Count: state.Count, Error: state.Error,
					Retryable: state.Retryable, Fingerprint: state.Fingerprint,
					UpdatedAt: state.UpdatedAt,
				}
			}
		}
	}
	for _, ev := range e.snapshotEvents() {
		stage, target, ok := parseStageEventSource(ev.Source)
		if !ok {
			continue
		}
		key := stageViewKey(stage, target)
		view := views[key]
		view.Stage, view.Target = stage, target
		if ev.Phase == "start" {
			view.Status = "running"
		} else if ev.Phase == "done" {
			view.Count = ev.Count
			view.DurationMS = ev.Dur.Milliseconds()
			view.Error = ev.Err
			view.Retryable = ev.Retryable || ev.Err != ""
			if ev.Err != "" {
				view.Status = "error"
			} else {
				view.Status = "success"
			}
		}
		views[key] = view
	}
	items := make([]stageStatusView, 0, len(views))
	for _, view := range views {
		items = append(items, view)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Stage != items[j].Stage {
			return items[i].Stage < items[j].Stage
		}
		return items[i].Target < items[j].Target
	})
	e.mu.Lock()
	status, errMsg := e.Status, e.ErrMsg
	e.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "status": status, "error": errMsg, "stages": items,
	})
}

type relationNode struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Label      string `json:"label"`
	Root       string `json:"root,omitempty"`
	Source     string `json:"source,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

type relationEdge struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Relation   string `json:"relation"`
	Source     string `json:"source,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

type relationsResp struct {
	Nodes    []relationNode `json:"nodes"`
	Edges    []relationEdge `json:"edges"`
	Stats    map[string]int `json:"stats"`
	Page     int            `json:"page"`
	PageSize int            `json:"page_size"`
}

// handleRelations returns a bounded graph projection of the current asset
// view. It derives only relationships represented by asset fields or hidden
// stage metadata, so unrelated passive results cannot invent edges.
func (s *server) handleRelations(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "id required")
		return
	}
	e, ok := s.store.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	rootFilter := strings.ToLower(strings.Trim(strings.TrimSpace(r.URL.Query().Get("root")), "."))
	page := parsePositiveInt(r.URL.Query().Get("page"), 1)
	pageSize := parsePositiveInt(r.URL.Query().Get("page_size"), 200)
	if pageSize > 1000 {
		pageSize = 1000
	}
	assets := e.snapshotAssets()
	nodeMap := map[string]relationNode{}
	edgeMap := map[string]relationEdge{}
	addNode := func(id, typ, label, root, source, confidence string) string {
		id = strings.TrimSpace(id)
		if id == "" || strings.TrimSpace(label) == "" {
			return ""
		}
		if _, exists := nodeMap[id]; !exists {
			nodeMap[id] = relationNode{ID: id, Type: typ, Label: label, Root: root, Source: source, Confidence: confidence}
		}
		return id
	}
	addEdge := func(from, to, rel, source, confidence string) {
		if from == "" || to == "" || from == to {
			return
		}
		key := from + "\x00" + to + "\x00" + rel
		if _, exists := edgeMap[key]; !exists {
			edgeMap[key] = relationEdge{From: from, To: to, Relation: rel, Source: source, Confidence: confidence}
		}
	}
	belongsToRoot := func(root string) bool {
		return rootFilter == "" || strings.EqualFold(root, rootFilter)
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(a.Host))
		if a.URL != "" {
			if u, err := neturl.Parse(a.URL); err == nil && u.Hostname() != "" && host == "" {
				host = strings.ToLower(u.Hostname())
			}
		}
		domain := strings.ToLower(strings.Trim(strings.TrimSpace(a.Domain), "."))
		if domain == "" && host != "" && !isIPLiteral(host) {
			domain = strings.Trim(strings.ToLower(host), ".")
		}
		root := core.RootDomain(domain)
		if root == "" && domain != "" {
			root = domain
		}
		if root == "" && host != "" && !isIPLiteral(host) {
			root = core.RootDomain(host)
		}
		if !belongsToRoot(root) {
			continue
		}
		rootID := addNode("root:"+root, "root", root, root, a.Source, "high")
		entityID := rootID
		if host != "" && !isIPLiteral(host) {
			host = strings.Trim(host, ".")
			if host != root {
				entityID = addNode("domain:"+host, "subdomain", host, root, a.Source, "high")
				addEdge(rootID, entityID, "subdomain", a.Source, "high")
			}
		}
		if a.IP != "" {
			ipID := addNode("ip:"+strings.ToLower(strings.TrimSpace(a.IP)), "ip", a.IP, root, a.Source, "high")
			addEdge(entityID, ipID, "resolves_to", a.Source, "high")
		}
		if hash := a.Raw["cert_sha256"]; hash != "" {
			certID := addNode("certificate:"+hash, "certificate", "TLS "+hash[:min(16, len(hash))], root, a.Source, "medium")
			addEdge(entityID, certID, "presents_certificate", a.Source, "medium")
		}
		if a.FaviconHash != "" {
			iconID := addNode("favicon:"+a.FaviconHash, "favicon", "favicon "+a.FaviconHash, root, a.Source, "low")
			addEdge(entityID, iconID, "shares_favicon_hint", a.Source, "low")
		}
		if a.ASN != "" {
			asnID := addNode("asn:"+strings.ToLower(strings.TrimSpace(a.ASN)), "asn", "AS"+strings.TrimSpace(a.ASN), root, a.Source, "medium")
			if a.IP != "" {
				addEdge("ip:"+strings.ToLower(strings.TrimSpace(a.IP)), asnID, "announced_by", a.Source, "medium")
			}
		}
		tags := strings.ToLower(strings.Join(a.Tags, ","))
		if a.Source == "cdninfo" || strings.Contains(tags, "cdn") {
			label := host
			if label == "" {
				label = a.Source
			}
			if vendors := a.Raw["vendors"]; vendors != "" {
				label += " (" + vendors + ")"
			}
			cdnID := addNode("cdn:"+host, "cdn", label, root, a.Source, "medium")
			addEdge(entityID, cdnID, "protected_by", a.Source, "medium")
		}
		if a.Source == "cdn_origin" || strings.Contains(tags, "origin-candidate") {
			label := a.Host
			if a.IP != "" {
				label += " (" + a.IP + ")"
			}
			originID := addNode("origin:"+strings.ToLower(label), "origin", label, root, a.Source, "low")
			addEdge(entityID, originID, "origin_candidate", a.Source, "low")
		}
		if a.Source == "dnsrecord" || a.Source == "dnsrecord_token" || strings.Contains(tags, "dns-record") || strings.Contains(tags, "dns-token") {
			label := a.Raw["type"] + "=" + a.Raw["value"]
			if label == "=" {
				label = a.Raw["provider"] + "=" + a.Raw["value"]
			}
			if label == "=" {
				label = a.Host
			}
			dnsID := addNode("dns:"+strings.ToLower(a.Raw["dedup_key"]), "dns_record", label, root, a.Source, "high")
			addEdge(entityID, dnsID, "dns_record", a.Source, "high")
		}
		if a.Source == "whoisrdap" || strings.Contains(tags, "registration") {
			label := a.Raw["registrar"]
			if label == "" {
				label = a.Raw["handle"]
			}
			if label == "" {
				label = "registration"
			}
			whoisID := addNode("whois:"+root+":"+strings.ToLower(label), "registration", label, root, a.Source, "medium")
			addEdge(entityID, whoisID, "registered_by", a.Source, "medium")
		}
	}
	nodes := make([]relationNode, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	edges := make([]relationEdge, 0, len(edgeMap))
	for _, edge := range edgeMap {
		edges = append(edges, edge)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		return edges[i].To < edges[j].To
	})
	totalNodes, totalEdges := len(nodes), len(edges)
	start := (page - 1) * pageSize
	if start > totalNodes {
		start = totalNodes
	}
	end := start + pageSize
	if end > totalNodes {
		end = totalNodes
	}
	pageNodes := nodes[start:end]
	visible := make(map[string]struct{}, len(pageNodes))
	for _, n := range pageNodes {
		visible[n.ID] = struct{}{}
	}
	pageEdges := make([]relationEdge, 0)
	for _, edge := range edges {
		if _, ok := visible[edge.From]; ok {
			if _, ok = visible[edge.To]; ok {
				pageEdges = append(pageEdges, edge)
			}
		}
	}
	writeJSON(w, http.StatusOK, relationsResp{
		Nodes: pageNodes, Edges: pageEdges,
		Stats: map[string]int{"nodes": totalNodes, "edges": totalEdges},
		Page:  page, PageSize: pageSize,
	})
}

func parsePositiveInt(raw string, fallback int) int {
	n := 0
	if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &n); err != nil || n <= 0 {
		return fallback
	}
	return n
}

func buildRootDomainRows(assets []*models.Asset) []analyzeRow {
	type agg struct {
		subs map[string]struct{}
		ips  map[string]struct{}
		tot  int
	}
	groups := map[string]*agg{}
	for _, a := range assets {
		host := core.ReportAssetHostname(a)
		if host == "" {
			continue
		}
		root := core.RootDomain(host)
		if root == "" {
			continue
		}
		g, ok := groups[root]
		if !ok {
			g = &agg{subs: map[string]struct{}{}, ips: map[string]struct{}{}}
			groups[root] = g
		}
		if host != root {
			g.subs[host] = struct{}{}
		}
		if a.IP != "" {
			g.ips[a.IP] = struct{}{}
		}
		g.tot++
	}
	rows := make([]analyzeRow, 0, len(groups))
	for k, v := range groups {
		rows = append(rows, analyzeRow{
			Key:   k,
			Count: v.tot,
			Extra: map[string]int{"sub_count": len(v.subs), "ip_count": len(v.ips)},
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Key < rows[j].Key
	})
	if len(rows) > 200 {
		rows = rows[:200]
	}
	return rows
}

func simpleCounts(assets []*models.Asset, getter func(*models.Asset) string, n int) []analyzeRow {
	counts := map[string]int{}
	for _, a := range assets {
		k := getter(a)
		if k == "" {
			k = "未知"
		}
		counts[k]++
	}
	rows := make([]analyzeRow, 0, len(counts))
	for k, v := range counts {
		rows = append(rows, analyzeRow{Key: k, Count: v})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Key < rows[j].Key
	})
	if n > 0 && len(rows) > n {
		rows = rows[:n]
	}
	return rows
}

// ----------------------------------------------------------------------------
// /api/company/candidates
//
//	POST {"keyword":"小米","source":"aiqicha"}
//	→ 200 {"candidates":[{name,pid,legal_name,credit_code,reg_capital,status,alive}...]}
//
// 只做公司名模糊搜索并列出候选身份字段，不采集资产、不落库。
// 用于前端「先预览候选、勾选目标、再精准采集」，规避搜"小米"混进无关公司的问题。
// ----------------------------------------------------------------------------

type candidatesReq struct {
	Keyword string `json:"keyword"`
	Source  string `json:"source"` // aiqicha | tianyancha；空则默认 aiqicha
}

func (s *server) handleCompanyCandidates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	var req candidatesReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, 400, "invalid json: "+err.Error())
		return
	}
	req.Keyword = strings.TrimSpace(req.Keyword)
	if req.Keyword == "" {
		writeError(w, 400, "keyword required")
		return
	}
	name := strings.TrimSpace(req.Source)
	if name == "" {
		name = "aiqicha"
	}
	src, ok := s.sources[name]
	if !ok {
		writeError(w, 404, "unknown source: "+name)
		return
	}
	cs, ok := src.(*enscansource.CompanySource)
	if !ok {
		writeError(w, 400, "source "+name+" 不支持公司候选预览（需 aiqicha/tianyancha）")
		return
	}
	cands, err := cs.Candidates(r.Context(), req.Keyword)
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"keyword": req.Keyword, "source": name, "candidates": cands})
}
