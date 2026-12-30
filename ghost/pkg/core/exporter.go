package core

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/hquip/agent_ai/pkg/models"
	"golang.org/x/net/publicsuffix"
)

// Columns 导出列顺序
var Columns = []string{
	"source", "ip", "port", "protocol", "domain", "host", "url",
	"service", "title", "server", "products", "os",
	"country", "province", "city", "asn", "org", "isp",
	"icp", "cert_subject", "cert_issuer", "cert_domains",
	"jarm", "ja3s", "favicon_hash", "tags", "update_time",
	// 股权穿透：控股关系与子公司域名的比例/层级/母公司/命中源。
	"related_company", "hold_ratio", "hold_level", "parent_company", "equity_sources",
}

// ToDataFrame 转为 DataFrame（用 map slice 模拟）
func ToDataFrame(assets []*models.Asset) []map[string]any {
	var rows []map[string]any
	for _, a := range assets {
		rows = append(rows, a.ToDict())
	}
	// 确保列顺序
	var out []map[string]any
	for _, row := range rows {
		ordered := make(map[string]any)
		for _, col := range Columns {
			ordered[col] = row[col]
		}
		out = append(out, ordered)
	}
	return out
}

// ToXLSX 导出为多 sheet 的 XLSX 综合报告（22+ sheet，与 Python build_report 对齐）。
// 见 xlsx_report.go 的 BuildReportSheets。
func ToXLSX(assets []*models.Asset, path string) error {
	return ToXLSXReport(assets, path)
}

// ToCSV 导出为 CSV
func ToCSV(assets []*models.Asset, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create csv: %w", err)
	}
	defer f.Close()
	writer := csv.NewWriter(f)
	defer writer.Flush()
	if err := writer.Write(Columns); err != nil {
		return fmt.Errorf("write header: %w", err)
	}
	for _, a := range assets {
		row := a.ToDict()
		var record []string
		for _, col := range Columns {
			val := row[col]
			if val == nil {
				record = append(record, "")
			} else {
				record = append(record, fmt.Sprintf("%v", val))
			}
		}
		if err := writer.Write(record); err != nil {
			return fmt.Errorf("write record: %w", err)
		}
	}
	return nil
}

// ToJSON 导出为 JSON
func ToJSON(assets []*models.Asset, path string) error {
	var rows []map[string]any
	for _, a := range assets {
		rows = append(rows, a.ToDict())
	}
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	return os.WriteFile(path, data, 0600)
}

// BuildReport 生成各 sheet 的数据（简化为 map）
func BuildReport(assets []*models.Asset) map[string][]map[string]any {
	df := ToDataFrame(assets)
	report := map[string][]map[string]any{
		"资产明细": df,
	}
	if len(df) == 0 {
		return report
	}
	// 按域名分组
	domainMap := make(map[string][]map[string]any)
	for _, row := range df {
		domain := row["domain"].(string)
		if domain == "" {
			continue
		}
		domainMap[domain] = append(domainMap[domain], row)
	}
	for domain, rows := range domainMap {
		report["域名_"+domain] = rows
	}
	return report
}

// RootDomain 用 publicsuffix 提取 eTLD+1（注册域）。导出版本，便于其它包复用。
//
// 例：www.example.co.uk → example.co.uk; sub.qq.com → qq.com；非域名输入返回原值或空。
func RootDomain(d string) string { return rootDomain(d) }

// NormalizeHostname 归一化证书 SAN / 子域名采集结果：
//   - 去首尾空白、小写；
//   - 剥前导通配符 "*."（证书里常见 *.example.com）；
//   - 去尾部根点；
//   - 含空格 / "@" 的非主机名（邮箱、说明文字等）判为无效返回空。
//
// 统一各子域源(ct_log/certspotter/...)的输出，让跨源去重能命中。
func NormalizeHostname(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.Trim(h, ".")
	if h == "" || strings.ContainsAny(h, " \t@") {
		return ""
	}
	return h
}

// SanitizeRootDomain 清洗用户填写的 root_domain 范围：
//   - 剥 scheme/path/端口、小写、去首尾根点；
//   - 邮箱 local@domain 取 @ 后的域名部分（security@tiktok.com → tiktok.com）；
//   - 结果不是合法主机名（无点、残留 @/空格等非法字符）返回空。
//
// 保留子域（如 src.tiktok.com）不强制取 eTLD+1：调用方可能就想把子域当范围。
func SanitizeRootDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	s = strings.Trim(s, ".")
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if s == "" || !strings.Contains(s, ".") {
		return ""
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return ""
		}
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
	}
	return s
}

// rootDomain 包内简写。
//
// 先剥 scheme/path/端口再取 eTLD+1：
// 之前用首个冒号切端口会把 "https://x" 误切成 "https"。
func rootDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	if d == "" {
		return d
	}
	// 去 scheme
	if i := strings.Index(d, "://"); i != -1 {
		d = d[i+3:]
	}
	// 去 path / query / fragment
	if i := strings.IndexAny(d, "/?#"); i != -1 {
		d = d[:i]
	}
	// 去尾部 :port —— 仅当只有一个冒号且冒号后全为数字，避免误切无方括号的 IPv6。
	if strings.Count(d, ":") == 1 {
		if i := strings.LastIndex(d, ":"); i != -1 && i+1 < len(d) && isAllDigits(d[i+1:]) {
			d = d[:i]
		}
	}
	d = strings.Trim(d, ".")
	if d == "" || !strings.Contains(d, ".") {
		return d
	}
	etld, err := publicsuffix.EffectiveTLDPlusOne(d)
	if err != nil || etld == "" {
		parts := strings.Split(d, ".")
		if len(parts) < 2 {
			return d
		}
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return etld
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ExportToFile 根据后缀导出
func ExportToFile(assets []*models.Asset, path string) error {
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".csv"):
		return ToCSV(assets, path)
	case strings.HasSuffix(strings.ToLower(path), ".xlsx"):
		return ToXLSX(assets, path)
	case strings.HasSuffix(strings.ToLower(path), ".json"):
		return ToJSON(assets, path)
	default:
		return fmt.Errorf("unsupported output format")
	}
}
