// Package core: rich multi-sheet XLSX report (port of Python core/exporter.py).
//
// 生成多个分析 sheet（移动/社交资产按类型拆成独立 sheet）：
//
//	资产明细 / 摘要 / 来源分布 / 端口统计 / 产品组件 TOP /
//	国家分布 / 城市分布 / ASN组织 / 根域归集 / 资产标签 /
//	路径明细 / 邮箱列表 / 移动APP / 微信公众号 / 微信小程序 / 微博-社交 /
//	企业信息 / 软件著作权 / 招投标 / 企业关系 /
//	供应链关联 / 泄露记录 / 敏感路径命中 / 证书归集 / CT log 子域 /
//	Wayback 历史 / CDN-防护 / 高价值资产-跨源 / 重点关注
//
// 用 excelize/v2 写真正的 .xlsx，冻结首行 + 自适应列宽。
package core

import (
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/models"
	"github.com/xuri/excelize/v2"
)

// SheetSpec 描述一个 sheet 的内容
type SheetSpec struct {
	Name    string
	Headers []string
	Rows    [][]any // 每行长度应当 == len(Headers)
}

var emailRE = regexp.MustCompile(`[\w.+\-]+@[\w.\-]+\.[A-Za-z]{2,}`)

// ToXLSXReport 写多 sheet XLSX 报告到文件路径。
func ToXLSXReport(assets []*models.Asset, path string) error {
	f, err := BuildXLSXFile(assets)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.SaveAs(path)
}

// WriteXLSXReport 写到任意 io.Writer（用于 HTTP 响应）。
func WriteXLSXReport(assets []*models.Asset, w io.Writer) error {
	f, err := BuildXLSXFile(assets)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Write(w)
}

// BuildXLSXFile 构造 excelize.File（调用方负责保存）。
func BuildXLSXFile(assets []*models.Asset) (*excelize.File, error) {
	specs := BuildReportSheets(assets)
	if len(specs) == 0 {
		// 至少有一个 sheet
		specs = []SheetSpec{{Name: "资产明细", Headers: []string{"备注"}, Rows: [][]any{{"无数据"}}}}
	}
	f := excelize.NewFile()
	defaultSheet := f.GetSheetName(0)

	for i, s := range specs {
		safeName := safeSheetName(s.Name)
		if i == 0 {
			if err := f.SetSheetName(defaultSheet, safeName); err != nil {
				return nil, fmt.Errorf("rename sheet: %w", err)
			}
		} else {
			if _, err := f.NewSheet(safeName); err != nil {
				return nil, fmt.Errorf("new sheet %q: %w", safeName, err)
			}
		}
		if err := writeSheet(f, safeName, s); err != nil {
			return nil, fmt.Errorf("write sheet %q: %w", safeName, err)
		}
	}
	if idx, err := f.GetSheetIndex(safeSheetName(specs[0].Name)); err == nil {
		f.SetActiveSheet(idx)
	}
	return f, nil
}

// safeSheetName Excel sheet 名不能含 []:*?/\, 最长 31 字符
func safeSheetName(name string) string {
	bad := "[]:*?/\\"
	out := name
	for _, c := range bad {
		out = strings.ReplaceAll(out, string(c), "-")
	}
	if r := []rune(out); len(r) > 31 {
		out = string(r[:31])
	}
	if out == "" {
		return "sheet"
	}
	return out
}

// streamRowThreshold 行数 >= 此值时改用 excelize StreamWriter。
// 经验值：5000 行以下普通写入更快（StreamWriter 启动有开销）；以上 StreamWriter 在 10w 行级数据上
// 速度 ~3-5×、峰值内存 ~40%。
const streamRowThreshold = 5000

// writeSheet 写一个 sheet：行数较少时全量写（含列宽自适应、冻结首行），
// 行数过多时降级到 StreamWriter（牺牲列宽自适应换性能/内存）。
func writeSheet(f *excelize.File, sheet string, s SheetSpec) error {
	if len(s.Rows) >= streamRowThreshold {
		return writeSheetStream(f, sheet, s)
	}
	return writeSheetEager(f, sheet, s)
}

// writeSheetEager 原行为：SetCellValue 全量写 + 列宽自适应 + 冻结首行
func writeSheetEager(f *excelize.File, sheet string, s SheetSpec) error {
	for ci, h := range s.Headers {
		cell, _ := excelize.CoordinatesToCellName(ci+1, 1)
		if err := f.SetCellValue(sheet, cell, h); err != nil {
			return err
		}
	}
	for ri, row := range s.Rows {
		for ci, v := range row {
			if ci >= len(s.Headers) {
				break
			}
			cell, _ := excelize.CoordinatesToCellName(ci+1, ri+2)
			if err := f.SetCellValue(sheet, cell, normalizeCell(v)); err != nil {
				return err
			}
		}
	}
	_ = f.SetPanes(sheet, &excelize.Panes{
		Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft",
	})
	// 自适应列宽
	for ci, h := range s.Headers {
		maxLen := runeLen(h)
		for ri, row := range s.Rows {
			if ri >= 200 || ci >= len(row) {
				if ri >= 200 {
					break
				}
				continue
			}
			ln := runeLen(fmt.Sprintf("%v", row[ci]))
			if ln > 60 {
				ln = 60
			}
			if ln > maxLen {
				maxLen = ln
			}
		}
		col, _ := excelize.ColumnNumberToName(ci + 1)
		width := float64(maxLen + 2)
		if width > 60 {
			width = 60
		}
		if width < 8 {
			width = 8
		}
		_ = f.SetColWidth(sheet, col, col, width)
	}
	return nil
}

// writeSheetStream 用 excelize.StreamWriter 写入大体量数据。
//
// 限制：
//   - Flush 之后该 sheet 不能再用 SetCellValue / SetColWidth / SetPanes，
//     所以列宽用「前 200 行表头采样估计」一次性写入。
//   - 冻结首行也必须在 StreamWriter 写入之前/之中处理：用 SetPanes 在调用方失败，
//     所以这里直接通过 SetPanes 在 NewStreamWriter 之前显式调用一次（部分版本支持）。
func writeSheetStream(f *excelize.File, sheet string, s SheetSpec) error {
	// 冻结首行：必须在 NewStreamWriter 之前
	_ = f.SetPanes(sheet, &excelize.Panes{
		Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft",
	})
	sw, err := f.NewStreamWriter(sheet)
	if err != nil {
		// 退化到 eager
		return writeSheetEager(f, sheet, s)
	}
	// 列宽：用表头长度 + 前 200 行采样估算
	for ci, h := range s.Headers {
		maxLen := runeLen(h)
		for ri := 0; ri < len(s.Rows) && ri < 200; ri++ {
			row := s.Rows[ri]
			if ci >= len(row) {
				continue
			}
			ln := runeLen(fmt.Sprintf("%v", row[ci]))
			if ln > 60 {
				ln = 60
			}
			if ln > maxLen {
				maxLen = ln
			}
		}
		width := float64(maxLen + 2)
		if width > 60 {
			width = 60
		}
		if width < 8 {
			width = 8
		}
		_ = sw.SetColWidth(ci+1, ci+1, width)
	}
	// 表头行
	headerRow := make([]any, len(s.Headers))
	for i, h := range s.Headers {
		headerRow[i] = h
	}
	if cell, err := excelize.CoordinatesToCellName(1, 1); err == nil {
		_ = sw.SetRow(cell, headerRow)
	}
	// 数据行（StreamWriter 必须按行号递增写）
	for ri, row := range s.Rows {
		cell, _ := excelize.CoordinatesToCellName(1, ri+2)
		// 长度对齐到 headers，越界截断
		vals := make([]any, len(s.Headers))
		for ci := 0; ci < len(s.Headers); ci++ {
			if ci < len(row) {
				vals[ci] = normalizeCell(row[ci])
			} else {
				vals[ci] = ""
			}
		}
		if err := sw.SetRow(cell, vals); err != nil {
			// 单行写入失败不致命，继续后续行
			continue
		}
	}
	return sw.Flush()
}

func runeLen(s string) int { return len([]rune(s)) }

func normalizeCell(v any) any {
	switch x := v.(type) {
	case nil:
		return ""
	case []string:
		return strings.Join(x, ",")
	default:
		return v
	}
}

// MaxRichSheetAssets 当资产数超过此阈值时，跳过 21 张昂贵的分析 sheet 只保留「资产明细」。
// 避免大数据集（>5w 条）在内存里堆全部 sheet 导致 OOM。前端会拿到正常文件，只是少几个 tab。
const MaxRichSheetAssets = 50000

// BuildReportSheets 按 Python core/exporter.py 顺序生成所有 sheet。
//
// 超过 MaxRichSheetAssets 时，第二个 sheet 写一行说明，不再跑高成本的全量聚合。
func BuildReportSheets(assets []*models.Asset) []SheetSpec {
	out := []SheetSpec{buildDetailSheet(assets)}
	if len(assets) == 0 {
		out = append(out, SheetSpec{Name: "摘要", Headers: []string{"备注"}, Rows: [][]any{{"无数据"}}})
		return out
	}
	if len(assets) > MaxRichSheetAssets {
		out = append(out, SheetSpec{
			Name:    "摘要",
			Headers: []string{"项目", "值"},
			Rows: [][]any{
				{"资产总数", len(assets)},
				{"提示", fmt.Sprintf("资产数 > %d，已自动跳过 21 张分析 sheet 以避免内存爆炸。", MaxRichSheetAssets)},
				{"建议", "如需分析图表，请在 dashboard 中按 来源/根域 先筛选后再导出。"},
			},
		})
		return out
	}
	out = append(out, buildSummarySheet(assets))
	out = append(out, valueCountsSheet(assets, "来源分布", "来源", "资产数",
		func(a *models.Asset) string { return a.Source }, 0))
	out = append(out, valueCountsSheet(assets, "端口统计", "端口", "数量",
		func(a *models.Asset) string {
			if a.Port == 0 {
				return ""
			}
			return fmt.Sprintf("%d", a.Port)
		}, 50))
	out = append(out, explodeCountsSheet(assets, "产品组件 TOP", "产品", "数量",
		func(a *models.Asset) []string { return a.Products }, 50))
	out = append(out, valueCountsSheet(assets, "国家分布", "国家", "数量",
		fallback(func(a *models.Asset) string { return a.Country }, "未知"), 50))
	out = append(out, valueCountsSheet(assets, "城市分布", "城市", "数量",
		fallback(func(a *models.Asset) string { return a.City }, "未知"), 50))
	out = append(out, valueCountsSheet(assets, "ASN组织", "组织", "数量",
		fallback(func(a *models.Asset) string { return a.Org }, "未知"), 50))

	if s := buildRootDomainSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildSubdomainSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildIPSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := explodeCountsSheetOpt(assets, "资产标签", "标签", "数量",
		func(a *models.Asset) []string { return a.Tags }, 0); s != nil {
		out = append(out, *s)
	}
	if s := buildPathSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildEmailSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildMailSystemSheet(assets); s != nil {
		out = append(out, *s)
	}
	out = append(out, buildMobileSocialSheets(assets)...)
	if s := buildEnterpriseSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildCopyrightSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildBiddingSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildCompanyRelationSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildSupplySheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildLeakSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildPathPivotSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildCertSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildCTSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildWaybackSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildCDNSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildCrossSourceSheet(assets); s != nil {
		out = append(out, *s)
	}
	if s := buildRiskySheet(assets); s != nil {
		out = append(out, *s)
	}
	return out
}

// ============================================================================
// 通用辅助
// ============================================================================

func fallback(getter func(*models.Asset) string, fb string) func(*models.Asset) string {
	return func(a *models.Asset) string {
		if v := getter(a); v != "" {
			return v
		}
		return fb
	}
}

func uniqueNonEmpty(assets []*models.Asset, getter func(*models.Asset) string) int {
	seen := map[string]struct{}{}
	for _, a := range assets {
		v := getter(a)
		if v != "" {
			seen[v] = struct{}{}
		}
	}
	return len(seen)
}

// valueCountsSheet 标量字段计数（pandas value_counts 等价）
func valueCountsSheet(assets []*models.Asset, sheet, keyLabel, valLabel string,
	getter func(*models.Asset) string, topN int) SheetSpec {
	counts := map[string]int{}
	for _, a := range assets {
		k := getter(a)
		if k == "" {
			continue
		}
		counts[k]++
	}
	return sortedCountsSheet(counts, sheet, keyLabel, valLabel, topN)
}

// explodeCountsSheet 列表字段 explode 后计数
func explodeCountsSheet(assets []*models.Asset, sheet, keyLabel, valLabel string,
	getter func(*models.Asset) []string, topN int) SheetSpec {
	counts := map[string]int{}
	for _, a := range assets {
		for _, k := range getter(a) {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			counts[k]++
		}
	}
	return sortedCountsSheet(counts, sheet, keyLabel, valLabel, topN)
}

// explodeCountsSheetOpt 同 explodeCountsSheet 但空时返回 nil
func explodeCountsSheetOpt(assets []*models.Asset, sheet, keyLabel, valLabel string,
	getter func(*models.Asset) []string, topN int) *SheetSpec {
	s := explodeCountsSheet(assets, sheet, keyLabel, valLabel, getter, topN)
	if len(s.Rows) == 0 {
		return nil
	}
	return &s
}

func sortedCountsSheet(counts map[string]int, sheet, keyLabel, valLabel string, topN int) SheetSpec {
	type kv struct {
		k string
		v int
	}
	kvs := make([]kv, 0, len(counts))
	for k, v := range counts {
		kvs = append(kvs, kv{k, v})
	}
	sort.Slice(kvs, func(i, j int) bool {
		if kvs[i].v != kvs[j].v {
			return kvs[i].v > kvs[j].v
		}
		return kvs[i].k < kvs[j].k
	})
	if topN > 0 && len(kvs) > topN {
		kvs = kvs[:topN]
	}
	rows := make([][]any, 0, len(kvs))
	for _, x := range kvs {
		rows = append(rows, []any{x.k, x.v})
	}
	return SheetSpec{Name: sheet, Headers: []string{keyLabel, valLabel}, Rows: rows}
}

// ============================================================================
// 具体 sheet builders
// ============================================================================

// buildDetailSheet "资产明细"
func buildDetailSheet(assets []*models.Asset) SheetSpec {
	headers := []string{
		"source", "ip", "port", "protocol", "domain", "host", "url",
		"service", "title", "server", "products", "os",
		"country", "province", "city", "asn", "org", "isp",
		"icp", "cert_subject", "cert_issuer", "cert_domains",
		"jarm", "ja3s", "favicon_hash", "tags", "update_time",
		// 股权穿透：子公司域名(host 型资产)带这些标记，保住"域名 ← 母公司/控股比例/层级"的关联。
		"parent_company", "hold_ratio", "hold_level",
	}
	rows := make([][]any, 0, len(assets))
	for _, a := range assets {
		rows = append(rows, []any{
			a.Source, a.IP, portOrEmpty(a.Port), a.Protocol, a.Domain, a.Host, a.URL,
			a.Service, a.Title, a.Server, strings.Join(a.Products, ","), a.OS,
			a.Country, a.Province, a.City, a.ASN, a.Org, a.ISP,
			a.ICP, a.CertSubject, a.CertIssuer, strings.Join(a.CertDomains, ","),
			a.JARM, a.JA3S, a.FaviconHash, strings.Join(a.Tags, ","), a.UpdateTime,
			rawVal(a, "parent_company"), rawVal(a, "hold_ratio"), rawVal(a, "hold_level"),
		})
	}
	return SheetSpec{Name: "资产明细", Headers: headers, Rows: rows}
}

func portOrEmpty(p int) any {
	if p == 0 {
		return ""
	}
	return p
}

// buildSummarySheet "摘要"
func buildSummarySheet(assets []*models.Asset) SheetSpec {
	uniqIP := uniqueNonEmpty(assets, func(a *models.Asset) string { return a.IP })
	uniqDomain := uniqueNonEmpty(assets, func(a *models.Asset) string { return a.Domain })
	uniqRoot := uniqueNonEmpty(assets, func(a *models.Asset) string { return rootDomain(a.Domain) })
	uniqPort := uniqueNonEmpty(assets, func(a *models.Asset) string {
		if a.Port == 0 {
			return ""
		}
		return fmt.Sprintf("%d", a.Port)
	})
	sources := map[string]struct{}{}
	for _, a := range assets {
		if a.Source != "" {
			sources[a.Source] = struct{}{}
		}
	}
	srcList := make([]string, 0, len(sources))
	for k := range sources {
		srcList = append(srcList, k)
	}
	sort.Strings(srcList)
	return SheetSpec{
		Name:    "摘要",
		Headers: []string{"指标", "值"},
		Rows: [][]any{
			{"生成时间", time.Now().Format("2006-01-02 15:04:05")},
			{"资产总数", len(assets)},
			{"独立 IP 数", uniqIP},
			{"域名数", uniqDomain},
			{"根域数", uniqRoot},
			{"端口种类", uniqPort},
			{"来源类型", strings.Join(srcList, ", ")},
		},
	}
}

// buildRootDomainSheet "根域归集"：按根域聚合（子域数 / IP 数 / 资产数）
func buildRootDomainSheet(assets []*models.Asset) *SheetSpec {
	type agg struct {
		subdomains map[string]struct{}
		ips        map[string]struct{}
		total      int
	}
	groups := map[string]*agg{}
	for _, a := range assets {
		host := ReportAssetHostname(a)
		if host == "" {
			continue
		}
		root := rootDomain(host)
		if root == "" {
			continue
		}
		g, ok := groups[root]
		if !ok {
			g = &agg{subdomains: map[string]struct{}{}, ips: map[string]struct{}{}}
			groups[root] = g
		}
		if host != root {
			g.subdomains[host] = struct{}{}
		}
		if a.IP != "" {
			g.ips[a.IP] = struct{}{}
		}
		g.total++
	}
	if len(groups) == 0 {
		return nil
	}
	type row struct {
		root           string
		subs, ips, tot int
	}
	rs := make([]row, 0, len(groups))
	for k, v := range groups {
		rs = append(rs, row{k, len(v.subdomains), len(v.ips), v.total})
	}
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].tot != rs[j].tot {
			return rs[i].tot > rs[j].tot
		}
		return rs[i].root < rs[j].root
	})
	rows := make([][]any, 0, len(rs))
	for _, r := range rs {
		rows = append(rows, []any{r.root, r.subs, r.ips, r.tot})
	}
	return &SheetSpec{
		Name:    "根域归集",
		Headers: []string{"root_domain", "子域数", "IP数", "资产数"},
		Rows:    rows,
	}
}

// buildSubdomainSheet "子域名"：所有域名类资产去重单列，免得淹没在"资产明细"里。
func buildSubdomainSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	seen := make(map[string]bool)
	for _, a := range assets {
		host := ReportAssetHostname(a)
		if host == "" {
			continue
		}
		if seen[host] {
			continue
		}
		seen[host] = true
		rows = append(rows, []any{host, a.IP, portOrEmpty(a.Port), a.Title, a.Source})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0])
	})
	return &SheetSpec{
		Name:    "子域名",
		Headers: []string{"子域名", "IP", "端口", "标题", "来源"},
		Rows:    rows,
	}
}

// buildIPSheet "IP资产"：所有带 IP 的资产，按 IP:端口 去重单列。
func buildIPSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	seen := make(map[string]bool)
	for _, a := range assets {
		if a.IP == "" {
			continue
		}
		k := a.IP + ":" + fmt.Sprintf("%d", a.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		rows = append(rows, []any{a.IP, portOrEmpty(a.Port), a.Domain, a.Org, a.Country, a.Source})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][1]) < fmt.Sprintf("%v", rows[j][1])
	})
	return &SheetSpec{
		Name:    "IP资产",
		Headers: []string{"IP", "端口", "域名", "组织", "国家", "来源"},
		Rows:    rows,
	}
}

// buildPathSheet "路径明细"：同一 host 下不同 URL 路径
func buildPathSheet(assets []*models.Asset) *SheetSpec {
	type item struct {
		host, domain, path, url, title, server, products, tags, source string
	}
	hostPaths := map[string]map[string]bool{}
	items := []item{}
	for _, a := range assets {
		if a.URL == "" || !strings.Contains(a.URL, "://") {
			continue
		}
		path := extractPath(a.URL)
		if path == "" {
			continue
		}
		host := a.Host
		if host == "" {
			host = a.Domain
		}
		if host == "" {
			continue
		}
		key := host + "|" + path
		if hostPaths[host] == nil {
			hostPaths[host] = map[string]bool{}
		}
		if hostPaths[host][key] {
			continue
		}
		hostPaths[host][key] = true
		items = append(items, item{
			host: host, domain: a.Domain, path: path, url: a.URL, title: a.Title,
			server: a.Server, products: strings.Join(a.Products, ","),
			tags: strings.Join(a.Tags, ","), source: a.Source,
		})
	}
	if len(items) == 0 {
		return nil
	}
	hostCount := map[string]int{}
	for h, paths := range hostPaths {
		hostCount[h] = len(paths)
	}
	sort.Slice(items, func(i, j int) bool {
		if hostCount[items[i].host] != hostCount[items[j].host] {
			return hostCount[items[i].host] > hostCount[items[j].host]
		}
		if items[i].host != items[j].host {
			return items[i].host < items[j].host
		}
		return items[i].path < items[j].path
	})
	rows := make([][]any, 0, len(items))
	for _, it := range items {
		rows = append(rows, []any{
			hostCount[it.host], it.host, it.domain, it.path, it.url, it.title,
			it.server, it.products, it.tags, it.source,
		})
	}
	return &SheetSpec{
		Name: "路径明细",
		Headers: []string{
			"host_path_count", "host", "domain", "path", "url",
			"title", "server", "products", "tags", "source",
		},
		Rows: rows,
	}
}

func extractPath(u string) string {
	parsed, err := url.Parse(u)
	if err != nil || parsed == nil {
		return ""
	}
	p := parsed.Path
	if parsed.RawQuery != "" {
		p += "?" + parsed.RawQuery
	}
	if p == "" || p == "/" {
		return ""
	}
	return p
}

// buildEmailSheet "邮箱列表"
var emailSourceRE = regexp.MustCompile(`email|^hibp$|^psbdmp$|^intelx$|github_commits|hudsonrock|proxynova|breachdirectory`)
var emailTagRE = regexp.MustCompile(`\bemail\b|email泄露`)

func buildEmailSheet(assets []*models.Asset) *SheetSpec {
	type row struct {
		email, domain, sources, tags, org, title, updateTime string
	}
	rows := []row{}
	bySources := map[string]map[string]struct{}{} // email -> set of source
	for _, a := range assets {
		isEmail := strings.Contains(a.Host, "@")
		if !isEmail {
			if emailRE.MatchString(a.Title) {
				isEmail = true
			} else if a.Service == "email" {
				isEmail = true
			} else if tagstr := strings.Join(a.Tags, ","); emailTagRE.MatchString(tagstr) {
				isEmail = true
			} else if emailSourceRE.MatchString(a.Source) {
				isEmail = true
			}
		}
		if !isEmail {
			continue
		}
		em := ""
		if strings.Contains(a.Host, "@") {
			if m := emailRE.FindString(a.Host); m != "" {
				em = strings.ToLower(m)
			}
		}
		if em == "" {
			if m := emailRE.FindString(a.Title); m != "" {
				em = strings.ToLower(m)
			}
		}
		if em == "" {
			continue
		}
		if bySources[em] == nil {
			bySources[em] = map[string]struct{}{}
		}
		if a.Source != "" {
			bySources[em][a.Source] = struct{}{}
		}
		// 同邮箱保留第一条
		found := false
		for _, r := range rows {
			if r.email == em {
				found = true
				break
			}
		}
		if found {
			continue
		}
		domain := ""
		if at := strings.LastIndex(em, "@"); at >= 0 && at < len(em)-1 {
			domain = em[at+1:]
		}
		rows = append(rows, row{
			email: em, domain: domain, tags: strings.Join(a.Tags, ","),
			org: a.Org, title: a.Title, updateTime: a.UpdateTime,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	// fill sources
	for i := range rows {
		set := bySources[rows[i].email]
		ss := make([]string, 0, len(set))
		for s := range set {
			ss = append(ss, s)
		}
		sort.Strings(ss)
		rows[i].sources = strings.Join(ss, ", ")
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].domain != rows[j].domain {
			return rows[i].domain < rows[j].domain
		}
		return rows[i].email < rows[j].email
	})
	out := make([][]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, []any{r.email, r.domain, r.sources, r.tags, r.org, r.title, r.updateTime})
	}
	return &SheetSpec{
		Name:    "邮箱列表",
		Headers: []string{"邮箱", "域名", "命中源", "标签", "公司", "标题/上下文", "更新时间"},
		Rows:    out,
	}
}

// 邮件服务端口（SMTP/POP3/IMAP，含 SSL/STARTTLS 变体）。
var mailPorts = map[int]bool{25: true, 110: true, 143: true, 465: true, 587: true, 993: true, 995: true}

// 邮件系统产品/标题特征。
var mailProductRE = regexp.MustCompile(`(?i)exchange|coremail|postfix|dovecot|zimbra|mailenable|imail|sendmail|qmail|webmail|outlook web|owa|roundcube|winmail|u-mail|turbomail|anymacro|richmail|邮件系统|邮件服务`)

// buildMailSystemSheet "邮件系统"：邮件服务器资产（区别于"邮箱列表"的邮箱地址）。
// 按邮件端口 + 产品/标题特征 + 主机名前缀(mail./mx/smtp./imap./pop.) 识别。
func buildMailSystemSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	seen := make(map[string]bool)
	for _, a := range assets {
		isMail := mailPorts[a.Port]
		if !isMail {
			hay := strings.ToLower(a.Title + " " + a.Server + " " + strings.Join(a.Products, ","))
			if mailProductRE.MatchString(hay) {
				isMail = true
			}
		}
		if !isMail {
			h := strings.ToLower(a.Host)
			if strings.HasPrefix(h, "mail.") || strings.HasPrefix(h, "mx") ||
				strings.HasPrefix(h, "smtp.") || strings.HasPrefix(h, "imap.") ||
				strings.HasPrefix(h, "pop.") || strings.HasPrefix(h, "exmail.") ||
				strings.Contains(h, "webmail") {
				isMail = true
			}
		}
		if !isMail {
			continue
		}
		k := strings.ToLower(a.Host) + "|" + a.IP + ":" + fmt.Sprintf("%d", a.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		rows = append(rows, []any{
			a.Host, a.IP, portOrEmpty(a.Port), a.Title, a.Server,
			strings.Join(a.Products, ","), a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][1]) < fmt.Sprintf("%v", rows[j][1])
	})
	return &SheetSpec{
		Name:    "邮件系统",
		Headers: []string{"Host", "IP", "端口", "标题", "Server", "组件", "来源"},
		Rows:    rows,
	}
}

// appSourceRE 旧的 zerozone app/apk 来源识别（仍用于 mobileCategory 兜底）。
var appSourceRE = regexp.MustCompile(`zerozone-(?:app|apk)`)

// buildMobileSocialSheets 把移动/社交资产按类型拆成多个独立 sheet：
// 移动APP / 微信公众号 / 微信小程序 / 微博-社交。
//
// 识别覆盖 enscan(爱企查/天眼查，靠 tags/标题) + app_market_search(平台 tag) + zerozone(source)，
// 比旧版只认 service=app/apk || zerozone-app/apk 召回更全（旧逻辑会漏掉企业测绘来的移动资产）。
func buildMobileSocialSheets(assets []*models.Asset) []SheetSpec {
	cats := map[string][][]any{}
	for _, a := range assets {
		cat := mobileCategory(a)
		if cat == "" {
			continue
		}
		platform := ""
		if cat == "APP" {
			platform = appPlatform(a)
		}
		cats[cat] = append(cats[cat], []any{
			cleanAppName(a.Title), platform, appIdentity(a), a.URL, a.Org, a.ICP,
			strings.Join(a.Tags, ","), a.Source, a.UpdateTime,
		})
	}
	order := []struct{ key, sheet string }{
		{"APP", "移动APP"},
		{"公众号", "微信公众号"},
		{"小程序", "微信小程序"},
		{"微博", "微博-社交"},
	}
	headers := []string{"名称", "平台/类型", "标识/详情", "链接", "公司", "ICP", "标签", "来源", "更新时间"}
	var out []SheetSpec
	for _, o := range order {
		rows := cats[o.key]
		if len(rows) == 0 {
			continue
		}
		sort.SliceStable(rows, func(i, j int) bool {
			ci, cj := fmt.Sprintf("%v", rows[i][4]), fmt.Sprintf("%v", rows[j][4]) // 公司
			if ci != cj {
				return ci < cj
			}
			return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0]) // 名称
		})
		out = append(out, SheetSpec{Name: o.sheet, Headers: headers, Rows: rows})
	}
	return out
}

// appIdentity 组装移动应用的标识/详情列：小程序 appid+原始id+首页路径、公众号微信号等
// （0.zone 移动应用详情，用于小程序逆向 / wxapkg 提取 / APP 定位）。下载链接单列在"链接"，此处不重复。
func appIdentity(a *models.Asset) string {
	var parts []string
	if v := rawVal(a, "appid"); v != "" {
		parts = append(parts, "appid="+v)
	}
	if v := rawVal(a, "original_id"); v != "" {
		parts = append(parts, "原始id="+v)
	}
	if v := rawVal(a, "page_path"); v != "" {
		parts = append(parts, "首页="+v)
	}
	if v := rawVal(a, "wechat_id"); v != "" {
		parts = append(parts, "微信号="+v)
	}
	return strings.Join(parts, "  ")
}

// hasTag 精确匹配某个 tag（忽略大小写、去空白）。
func hasTag(a *models.Asset, want string) bool {
	for _, t := range a.Tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// hasTagContains tag 含子串（用于"小程序"等可能是 tag 一部分的情况）。
func hasTagContains(a *models.Asset, sub string) bool {
	for _, t := range a.Tags {
		if strings.Contains(t, sub) {
			return true
		}
	}
	return false
}

// mobileCategory 判断资产属于哪类移动/社交资产；空=不是。
// 顺序：小程序 > 公众号 > 微博 > APP（小程序/公众号可能同时带 app/wechat tag，先判更具体的）。
func mobileCategory(a *models.Asset) string {
	title := a.Title
	low := strings.ToLower(title)
	switch {
	case hasTagContains(a, "小程序") || strings.Contains(low, "小程序") ||
		hasTag(a, "miniapp") || hasTag(a, "mini_program") || hasTag(a, "alipay_mp"):
		return "小程序"
	case hasTag(a, "wechat") || hasTag(a, "wechat_mp") || hasTagContains(a, "公众号") ||
		strings.Contains(title, "[Wechat]") || strings.Contains(low, "公众号"):
		return "公众号"
	case hasTag(a, "weibo") || hasTag(a, "social") ||
		strings.Contains(title, "[Weibo]") || strings.Contains(low, "微博"):
		return "微博"
	case a.Service == "app" || a.Service == "apk" ||
		hasTag(a, "app") || hasTag(a, "apk") || hasTag(a, "mobile") || hasTag(a, "market") ||
		strings.Contains(title, "[APP]") || appSourceRE.MatchString(a.Source):
		return "APP"
	}
	return ""
}

// appPlatform 粗判 APP 平台：iOS / 安卓 / 空（未知）。
func appPlatform(a *models.Asset) string {
	s := strings.ToLower(a.Title + "," + strings.Join(a.Tags, ",") + "," + a.URL)
	switch {
	case strings.Contains(s, "ios") || strings.Contains(s, "iphone") ||
		strings.Contains(s, "app_store") || strings.Contains(s, "apps.apple"):
		return "iOS"
	case strings.Contains(s, "android") || strings.Contains(s, "安卓") || strings.Contains(s, "apk") ||
		strings.Contains(s, "google_play") || strings.Contains(s, "play.google") ||
		strings.Contains(s, "huawei") || strings.Contains(s, "xiaomi") ||
		strings.Contains(s, "oppo") || strings.Contains(s, "vivo") ||
		strings.Contains(s, "yingyongbao") || strings.Contains(s, "wandoujia"):
		return "安卓"
	}
	return ""
}

// cleanAppName 去掉 Title 的 [APP]/[Wechat]/[Weibo] 前缀，保留可读名称。
func cleanAppName(title string) string {
	for _, p := range []string{"[APP] ", "[Wechat] ", "[Weibo] ", "[APP]", "[Wechat]", "[Weibo]"} {
		if strings.HasPrefix(title, p) {
			return strings.TrimSpace(title[len(p):])
		}
	}
	return title
}

// stripTitlePrefix 去掉任意 "[xxx] " 标题前缀（enscan 资产 Title 多为 "[字段] 名称"）。
func stripTitlePrefix(title string) string {
	if strings.HasPrefix(title, "[") {
		if i := strings.Index(title, "]"); i >= 0 {
			return strings.TrimSpace(title[i+1:])
		}
	}
	return title
}

// rawVal 安全读取 asset.Raw[key]。
func rawVal(a *models.Asset, key string) string {
	if a.Raw == nil {
		return ""
	}
	return a.Raw[key]
}

// firstNonEmptyStr 返回第一个非空字符串。
func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// buildEnterpriseSheet "企业信息"：enscan 企业基本信息（Title 前缀 [Company]）。
func buildEnterpriseSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		if !strings.HasPrefix(a.Title, "[Company]") {
			continue
		}
		rows = append(rows, []any{
			stripTitlePrefix(a.Title), rawVal(a, "status"), rawVal(a, "phone"),
			rawVal(a, "email"), rawVal(a, "credit_code"),
			firstNonEmptyStr(a.URL, a.Host, a.Domain), a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0])
	})
	return &SheetSpec{
		Name:    "企业信息",
		Headers: []string{"公司名称", "经营状态", "电话", "邮箱", "统一社会信用代码", "官网", "来源"},
		Rows:    rows,
	}
}

// buildCopyrightSheet "软件著作权"：enscan copyright（软著）。
func buildCopyrightSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		if !hasTag(a, "copyright") {
			continue
		}
		rows = append(rows, []any{
			stripTitlePrefix(a.Title), rawVal(a, "company"), a.Source, a.UpdateTime,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ci, cj := fmt.Sprintf("%v", rows[i][1]), fmt.Sprintf("%v", rows[j][1])
		if ci != cj {
			return ci < cj
		}
		return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0])
	})
	return &SheetSpec{
		Name:    "软件著作权",
		Headers: []string{"软件名称", "公司", "来源", "更新时间"},
		Rows:    rows,
	}
}

// buildBiddingSheet "招投标"：enscan bidding（软件/系统类招投标，含中标方=潜在供应商）。
func buildBiddingSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		if !hasTag(a, "bidding") {
			continue
		}
		rows = append(rows, []any{
			a.Org, rawVal(a, "bidding_title"), rawVal(a, "tender"), rawVal(a, "district"),
			rawVal(a, "matched_keywords"), firstNonEmptyStr(rawVal(a, "publish_date"), a.UpdateTime), a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0])
	})
	return &SheetSpec{
		Name:    "招投标",
		Headers: []string{"中标方/供应商", "项目标题", "招标方", "地域", "匹配关键词", "发布日期", "来源"},
		Rows:    rows,
	}
}

// 企业关系字段 → 中文标签。
var relationLabel = []struct{ tag, label string }{
	{"invest", "投资"}, {"holds", "控股"}, {"branch", "分支"},
	{"partner", "股东"}, {"supplier", "供应商"}, {"stockchart", "股权"},
}

// buildCompanyRelationSheet "企业关系"：投资/控股/分支/股东/供应商/股权（排除已单列的招投标）。
func buildCompanyRelationSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		if hasTag(a, "bidding") {
			continue // 招投标单独成 sheet
		}
		rel := ""
		for _, r := range relationLabel {
			if hasTag(a, r.tag) {
				rel = r.label
				break
			}
		}
		if rel == "" {
			continue
		}
		parent := rawVal(a, "parent_company") // 穿透标记的直接母公司（三级时才与根公司不同）
		if parent == "" {
			parent = rawVal(a, "company")
		}
		rows = append(rows, []any{
			rel, stripTitlePrefix(a.Title), parent, rawVal(a, "hold_ratio"), rawVal(a, "hold_level"),
			rawVal(a, "related_pid"), rawVal(a, "equity_sources"), a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][2]) < fmt.Sprintf("%v", rows[j][2])
	})
	return &SheetSpec{
		Name:    "企业关系",
		Headers: []string{"关系", "关联企业", "母公司", "控股比例", "层级", "关联PID", "命中源", "来源"},
		Rows:    rows,
	}
}

// buildSupplySheet "供应链关联"
var supplyRE = regexp.MustCompile(`fofa-supply|fofa-customer|github_org|zerozone-(?:org|member|branch|code)`)

func buildSupplySheet(assets []*models.Asset) *SheetSpec {
	bucket := func(src string) string {
		switch {
		case strings.Contains(src, "fofa-supply"):
			return "🔗 自动 pivot"
		case strings.Contains(src, "fofa-customer"):
			return "👥 vendor 客户"
		case strings.Contains(src, "github_org"):
			return "🐙 GitHub 组织"
		case strings.Contains(src, "zerozone-org"):
			return "🏢 公司"
		case strings.Contains(src, "zerozone-member"):
			return "👤 成员"
		case strings.Contains(src, "zerozone-branch"):
			return "🏢 分支"
		case strings.Contains(src, "zerozone-code"):
			return "💻 代码泄露"
		}
		return "其它"
	}
	rows := [][]any{}
	for _, a := range assets {
		if !supplyRE.MatchString(a.Source) {
			continue
		}
		rows = append(rows, []any{
			bucket(a.Source), a.Host, a.Domain, a.IP, portOrEmpty(a.Port), a.URL,
			a.Title, a.Org, a.ICP, strings.Join(a.Tags, ","), a.Source, a.UpdateTime,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][7]) < fmt.Sprintf("%v", rows[j][7])
	})
	return &SheetSpec{
		Name: "供应链关联",
		Headers: []string{
			"类别", "Host", "域名", "IP", "端口", "URL",
			"标题", "公司", "ICP", "标签", "来源", "更新时间",
		},
		Rows: rows,
	}
}

// buildLeakSheet "泄露记录"
var leakRE = regexp.MustCompile(`hibp|intelx_leak|intelx|psbdmp|leakix|telegram_leaks|tor_intel|ahmia_search|leak_agg|ransomware_live|github_secrets|hunter-verify`)

func buildLeakSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		if !leakRE.MatchString(a.Source) {
			continue
		}
		rows = append(rows, []any{
			a.Source, a.Host, a.Domain, a.URL, a.Title,
			strings.Join(a.Tags, ","), a.Org, a.UpdateTime,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][1]) < fmt.Sprintf("%v", rows[j][1])
	})
	return &SheetSpec{
		Name:    "泄露记录",
		Headers: []string{"来源", "Host", "域名", "URL", "描述", "标签", "公司", "时间"},
		Rows:    rows,
	}
}

// buildPathPivotSheet "敏感路径命中"
var pathPivotCategories = map[string]struct{}{
	"secret": {}, "admin": {}, "cve_proned": {}, "api": {},
	"debug": {}, "auth": {}, "upload": {},
}

func buildPathPivotSheet(assets []*models.Asset) *SheetSpec {
	pickTpl := func(tags []string) string {
		for _, t := range tags {
			t = strings.TrimSpace(t)
			if strings.HasPrefix(t, "template:") {
				return t[len("template:"):]
			}
		}
		return ""
	}
	pickCat := func(tags []string) string {
		for _, t := range tags {
			t = strings.TrimSpace(t)
			if _, ok := pathPivotCategories[t]; ok {
				return t
			}
		}
		return ""
	}
	rows := [][]any{}
	for _, a := range assets {
		joined := strings.Join(a.Tags, ",")
		if !strings.Contains(joined, "high-value") && !strings.Contains(joined, "template:") {
			continue
		}
		rows = append(rows, []any{
			pickCat(a.Tags), pickTpl(a.Tags), a.Host, a.URL, a.Title,
			a.Server, strings.Join(a.Products, ","), joined, a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != aj {
			return ai < aj
		}
		bi, bj := fmt.Sprintf("%v", rows[i][1]), fmt.Sprintf("%v", rows[j][1])
		if bi != bj {
			return bi < bj
		}
		return fmt.Sprintf("%v", rows[i][2]) < fmt.Sprintf("%v", rows[j][2])
	})
	return &SheetSpec{
		Name:    "敏感路径命中",
		Headers: []string{"类别", "模板", "Host", "URL", "标题", "Server", "组件", "标签", "来源"},
		Rows:    rows,
	}
}

// buildCertSheet "证书归集"
func buildCertSheet(assets []*models.Asset) *SheetSpec {
	type agg struct {
		count   int
		ips     map[string]struct{}
		domains map[string]struct{}
		issuers map[string]struct{}
		certDom map[string]struct{}
	}
	groups := map[string]*agg{}
	for _, a := range assets {
		if a.CertSubject == "" && a.CertIssuer == "" && len(a.CertDomains) == 0 {
			continue
		}
		key := a.CertSubject
		if key == "" {
			key = "(无主体)"
		}
		g, ok := groups[key]
		if !ok {
			g = &agg{
				ips: map[string]struct{}{}, domains: map[string]struct{}{},
				issuers: map[string]struct{}{}, certDom: map[string]struct{}{},
			}
			groups[key] = g
		}
		g.count++
		if a.IP != "" {
			g.ips[a.IP] = struct{}{}
		}
		if a.Domain != "" {
			g.domains[a.Domain] = struct{}{}
		}
		if a.CertIssuer != "" {
			g.issuers[a.CertIssuer] = struct{}{}
		}
		for _, d := range a.CertDomains {
			if d != "" {
				g.certDom[d] = struct{}{}
			}
		}
	}
	if len(groups) == 0 {
		return nil
	}
	type row struct {
		subject string
		count   int
		ips     int
		domains int
		issuers string
		certDom string
	}
	rs := make([]row, 0, len(groups))
	for k, v := range groups {
		issuers := setToString(v.issuers, 200)
		certDom := setToString(v.certDom, 300)
		rs = append(rs, row{k, v.count, len(v.ips), len(v.domains), issuers, certDom})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].count > rs[j].count })
	rows := make([][]any, 0, len(rs))
	for _, r := range rs {
		rows = append(rows, []any{r.subject, r.count, r.ips, r.domains, r.issuers, r.certDom})
	}
	return &SheetSpec{
		Name:    "证书归集",
		Headers: []string{"证书主体", "资产数", "IP数", "域名数", "签发者", "含域"},
		Rows:    rows,
	}
}

func setToString(set map[string]struct{}, maxLen int) string {
	ss := make([]string, 0, len(set))
	for s := range set {
		ss = append(ss, s)
	}
	sort.Strings(ss)
	out := strings.Join(ss, ", ")
	if len([]rune(out)) > maxLen {
		r := []rune(out)
		out = string(r[:maxLen])
	}
	return out
}

// buildCTSheet "CT log 子域"
var ctRE = regexp.MustCompile(`^(?:ctlog|certspotter|crt\.sh|chaos|rapiddns|dnsdumpster)`)

func buildCTSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	seen := map[string]bool{}
	for _, a := range assets {
		if !ctRE.MatchString(a.Source) {
			continue
		}
		key := a.Domain
		if key == "" {
			key = a.Host
		}
		if key == "" {
			continue
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, []any{a.Domain, a.Host, a.IP, a.Source, a.UpdateTime})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][0]), fmt.Sprintf("%v", rows[j][0])
		if ai != "" && aj != "" {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][1]) < fmt.Sprintf("%v", rows[j][1])
	})
	return &SheetSpec{
		Name:    "CT log 子域",
		Headers: []string{"域名", "Host", "IP", "来源", "时间"},
		Rows:    rows,
	}
}

// buildWaybackSheet "Wayback 历史"
func buildWaybackSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	seen := map[string]bool{}
	for _, a := range assets {
		if a == nil {
			continue
		}
		isWayback := false
		for _, name := range strings.Split(a.Source, "+") {
			if strings.EqualFold(strings.TrimSpace(name), "wayback") {
				isWayback = true
				break
			}
		}
		if !isWayback || a.URL == "" {
			continue
		}
		digest := strings.TrimSpace(a.Raw["digest"])
		version := digest
		if version == "" {
			version = strings.TrimSpace(a.Raw["timestamp"])
		}
		key := a.URL + "\x00" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		archivedAt := strings.TrimSpace(a.Raw["archived_at"])
		if archivedAt == "" {
			archivedAt = a.UpdateTime
		}
		rows = append(rows, []any{
			a.URL, a.Host, a.Domain,
			a.Raw["historical_category"], a.Raw["historical_categories"], a.Raw["historical_score"],
			a.Raw["historical_parameters"], a.Raw["statuscode"], a.Raw["mimetype"], digest,
			archivedAt, a.Raw["snapshot_raw_url"], a.Title, a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		leftScore, _ := strconv.Atoi(fmt.Sprintf("%v", rows[i][5]))
		rightScore, _ := strconv.Atoi(fmt.Sprintf("%v", rows[j][5]))
		if leftScore != rightScore {
			return leftScore > rightScore
		}
		if rows[i][10] != rows[j][10] {
			return fmt.Sprintf("%v", rows[i][10]) > fmt.Sprintf("%v", rows[j][10])
		}
		return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0])
	})
	return &SheetSpec{
		Name: "Wayback 历史",
		Headers: []string{
			"URL", "Host", "域名", "高价值类别", "全部类别", "评分", "关键参数",
			"历史状态码", "MIME", "Digest", "归档时间", "原始快照 URL", "标题", "来源",
		},
		Rows: rows,
	}
}

// buildCDNSheet "CDN-防护"
func buildCDNSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		isCDN := false
		for _, t := range a.Tags {
			if t == "CDN" {
				isCDN = true
				break
			}
		}
		if !isCDN {
			continue
		}
		rows = append(rows, []any{
			a.Host, a.Domain, a.IP, a.Org, a.ISP, a.Server,
			strings.Join(a.Tags, ","), a.Source,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ai, aj := fmt.Sprintf("%v", rows[i][3]), fmt.Sprintf("%v", rows[j][3])
		if ai != aj {
			return ai < aj
		}
		return fmt.Sprintf("%v", rows[i][0]) < fmt.Sprintf("%v", rows[j][0])
	})
	return &SheetSpec{
		Name:    "CDN-防护",
		Headers: []string{"Host", "域名", "IP", "组织", "ISP", "Server", "标签", "来源"},
		Rows:    rows,
	}
}

// buildCrossSourceSheet "高价值资产-跨源"：source 含 "+"
func buildCrossSourceSheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		if !strings.Contains(a.Source, "+") {
			continue
		}
		rows = append(rows, []any{
			a.Source, a.IP, portOrEmpty(a.Port), a.Protocol, a.Domain, a.Host, a.URL,
			a.Service, a.Title, a.Server, strings.Join(a.Products, ","),
			a.Country, a.City, a.Org, a.ICP, strings.Join(a.Tags, ","), a.UpdateTime,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	return &SheetSpec{
		Name: "高价值资产-跨源",
		Headers: []string{
			"source", "ip", "port", "protocol", "domain", "host", "url",
			"service", "title", "server", "products",
			"country", "city", "org", "icp", "tags", "update_time",
		},
		Rows: rows,
	}
}

// buildRiskySheet "重点关注"：tags 含 敏感端口/后台/登录
func buildRiskySheet(assets []*models.Asset) *SheetSpec {
	rows := [][]any{}
	for _, a := range assets {
		joined := strings.Join(a.Tags, ",")
		if !strings.Contains(joined, "敏感端口") &&
			!strings.Contains(joined, "后台") &&
			!strings.Contains(joined, "登录") {
			continue
		}
		rows = append(rows, []any{
			a.Source, a.IP, portOrEmpty(a.Port), a.Domain, a.Host, a.URL,
			a.Title, a.Server, strings.Join(a.Products, ","),
			a.Country, a.City, a.Org, joined, a.UpdateTime,
		})
	}
	if len(rows) == 0 {
		return nil
	}
	return &SheetSpec{
		Name: "重点关注",
		Headers: []string{
			"source", "ip", "port", "domain", "host", "url",
			"title", "server", "products", "country", "city", "org", "tags", "update_time",
		},
		Rows: rows,
	}
}
