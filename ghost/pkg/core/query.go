package core

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// SupportedEngines 支持的引擎
var SupportedEngines = []string{"fofa", "quake", "hunter", "zoomeye", "shodan", "zerozone"}

// FieldMap DSL 字段 -> 各平台原生字段名
var FieldMap = map[string]map[string]string{
	"fofa": {
		"domain": "domain", "host": "host", "ip": "ip", "port": "port",
		"title": "title", "body": "body", "server": "server", "header": "header",
		"cert": "cert", "icp": "icp", "country": "country", "city": "city",
		"org": "org", "asn": "asn", "app": "app", "product": "app",
		"os": "os", "jarm": "jarm", "favicon": "icon_hash", "service": "protocol",
	},
	"quake": {
		"domain": "domain", "host": "hostname", "ip": "ip", "port": "port",
		"title": "title", "body": "response", "server": "service.http.server",
		"header": "service.response", "cert": "cert", "icp": "icp",
		"country": "country_code", "city": "city", "org": "isp", "asn": "asn",
		"app": "app", "product": "app", "os": "os",
		"jarm": "jarm", "favicon": "icon_hash", "service": "service",
	},
	"shodan": {
		"domain": "domain", "host": "hostname", "ip": "ip", "port": "port",
		"title": "title", "body": "html", "server": "server", "header": "http.title",
		"cert": "ssl", "country": "country", "city": "city", "org": "org",
		"asn": "asn", "app": "product", "product": "product",
		"os": "os", "jarm": "jarm", "favicon": "http.favicon.hash", "service": "product",
	},
	"zoomeye": {
		"domain": "hostname", "host": "hostname", "ip": "ip", "port": "port",
		"title": "title", "body": "banner", "server": "service", "header": "banner",
		"cert": "cert", "country": "country", "city": "city", "org": "org",
		"asn": "asn", "app": "service", "product": "service",
		"os": "os", "jarm": "jarm", "favicon": "favicon", "service": "service",
	},
	"hunter": {
		"domain": "domain", "host": "web.title", "ip": "ip", "port": "port",
		"title": "web.title", "body": "web.body", "server": "web.server",
		"header": "header", "cert": "cert", "country": "country", "city": "city",
		"org": "org", "asn": "asn", "app": "app", "product": "app",
		"os": "os", "jarm": "jarm", "favicon": "web.icon", "service": "protocol",
	},
	"zerozone": {
		"domain": "domain", "host": "host", "ip": "ip", "port": "port",
		"title": "title", "body": "content", "server": "server", "header": "header",
		"cert": "cert", "country": "country", "city": "city", "org": "org",
		"asn": "asn", "app": "app", "product": "app",
		"os": "os", "jarm": "jarm", "favicon": "favicon", "service": "service",
	},
}

// fieldEqRe 匹配「字段名=」片段。字段名允许点号，以便反向解析时整体命中
// 带点的原生字段（如 web.title= / service.http.server=）。
// 单趟扫描 + 回调替换，避免逐字段顺序替换时产物被后续轮次再次命中
// 导致的级联误替换（如 hunter: host="x" 误成 web.web.title="x"）。
var fieldEqRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.]*=`)

// TranslateToNative 将 DSL 翻译为指定引擎的原生语法
func TranslateToNative(dsl, engine string) (string, error) {
	if engine == "" {
		return "", fmt.Errorf("engine required")
	}
	fm, ok := FieldMap[engine]
	if !ok {
		return "", fmt.Errorf("unsupported engine: %s", engine)
	}
	// 单趟替换：每个 `field=` 只按**原始** DSL 字段查表一次，
	// 替换产物不再参与后续匹配，结果与 map 遍历顺序无关（确定性）。
	// 例：domain="example.com" -> domain="example.com"（字段名不变的平台原样保留）
	return replaceFields(dsl, fm), nil
}

// replaceFields 用 fm（dslField->nativeField）对 dsl 里所有 `field=` 做单趟替换。
// 未在 fm 中的字段名原样保留（含平台独家字段，如 fofa::is_honeypot 这类不带等号的写法不受影响）。
func replaceFields(dsl string, fm map[string]string) string {
	return fieldEqRe.ReplaceAllStringFunc(dsl, func(m string) string {
		field := m[:len(m)-1] // 去掉结尾的 '='
		if mapped, ok := fm[field]; ok {
			return mapped + "="
		}
		return m
	})
}

// TranslateAll 把 DSL 翻译到全部 SupportedEngines，返回 engine→native 的映射。
// 翻译失败的引擎会写入 errs 而不是 out（与 Python translate_all 等价）。
func TranslateAll(dsl string) (out map[string]string, errs map[string]error) {
	out = make(map[string]string, len(SupportedEngines))
	errs = make(map[string]error)
	for _, eng := range SupportedEngines {
		s, err := TranslateToNative(dsl, eng)
		if err != nil {
			errs[eng] = err
			continue
		}
		out[eng] = s
	}
	return out, errs
}

// ParseNative 将原生语句反解析为 DSL（简化实现）
func ParseNative(native, engine string) (string, error) {
	if engine == "" {
		return "", fmt.Errorf("engine required")
	}
	fm, ok := FieldMap[engine]
	if !ok {
		return "", fmt.Errorf("unsupported engine: %s", engine)
	}
	// 反向映射 nativeField->dslField；多个 DSL 字段可能映射到同一原生字段
	// （如 hunter: host/title 都→web.title），按 dslField 字典序取确定结果。
	rev := make(map[string]string, len(fm))
	dslFields := make([]string, 0, len(fm))
	for d := range fm {
		dslFields = append(dslFields, d)
	}
	sort.Strings(dslFields)
	for _, d := range dslFields {
		n := fm[d]
		if d == n {
			continue
		}
		if _, exists := rev[n]; !exists {
			rev[n] = d
		}
	}
	// 单趟替换，避免级联误替换（与 TranslateToNative 同理）。
	return replaceFields(native, rev), nil
}

// engineQuerySyntax 描述某个测绘引擎「字段查询」的写法：
//   - sep：字段与值之间的分隔符（fofa/hunter/zoomeye/zerozone 用 `=`，quake/shodan 用 `:`）
//   - domainField / ipField：域名 / IP 对应的原生字段名
//   - quote：值是否加引号（shodan 的 ip: 不带引号，其余带）
type engineQuerySyntax struct {
	sep         string
	domainField string
	ipField     string
	domainQuote bool
	ipQuote     bool
}

var engineQuerySyntaxes = map[string]engineQuerySyntax{
	"fofa":     {sep: "=", domainField: "domain", ipField: "ip", domainQuote: true, ipQuote: true},
	"hunter":   {sep: "=", domainField: "domain", ipField: "ip", domainQuote: true, ipQuote: true},
	"zoomeye":  {sep: "=", domainField: "domain", ipField: "ip", domainQuote: true, ipQuote: true},
	"zerozone": {sep: "=", domainField: "domain", ipField: "ip", domainQuote: true, ipQuote: true},
	"quake":    {sep: ": ", domainField: "domain", ipField: "ip", domainQuote: true, ipQuote: true},
	"shodan":   {sep: ":", domainField: "hostname", ipField: "ip", domainQuote: true, ipQuote: false},
}

// BuildEngineQuery 把「裸目标」(域名 / IP / URL) 转成指定测绘引擎的原生字段查询。
//
// 背景：runner 把原始 target 直接下发给各引擎；FOFA/Quake/... 需要的是
// `domain="x"` 这类带字段的语法，裸字符串会被当成全文关键字（语义不同、召回差），
// 部分平台直接判非法查询。此函数补上这一步。
//
// 规则（保守、零回归）：
//   - target 为空、引擎未知 → 原样返回；
//   - target 已是高级语法（含 = / && / || / 括号 / 引号）→ 原样透传，不二次包装；
//   - URL → 取 host 后按域名/IP 处理；
//   - 纯 IP → ipField；点分 ASCII 域名 → domainField；
//   - 其余无法判定（公司名 / 关键字等）→ 原样返回（交给上游 company 引导或引擎自身处理）。
func BuildEngineQuery(engine, target string) string {
	syn, ok := engineQuerySyntaxes[engine]
	if !ok {
		return target
	}
	t := strings.TrimSpace(target)
	if t == "" {
		return target
	}
	// URL：先剥出 host（URL 里可能带 ?a=b，不能当成高级语法）。
	if strings.Contains(t, "://") {
		if host := urlHost(t); host != "" {
			return syn.wrap(host)
		}
		return target
	}
	// 已是高级语法（FOFA 风格 DSL）：翻译成该引擎方言（字段名 + 分隔符 + 布尔运算符全翻译）。
	if looksLikeEngineQuery(t) {
		return TranslateQuery(t, engine)
	}
	return syn.wrap(t)
}

// wrap 按目标类型(IP/域名)生成原生查询；非 IP / 非域名返回原值不包装。
func (s engineQuerySyntax) wrap(val string) string {
	switch {
	case net.ParseIP(val) != nil:
		return field(s.ipField, s.sep, val, s.ipQuote)
	case isPlainDomain(val):
		return field(s.domainField, s.sep, val, s.domainQuote)
	default:
		return val
	}
}

func field(name, sep, val string, quote bool) string {
	if quote {
		return fmt.Sprintf(`%s%s"%s"`, name, sep, val)
	}
	return name + sep + val
}

// looksLikeEngineQuery 粗判 target 是否已经是「高级查询语句」而非裸目标。
func looksLikeEngineQuery(t string) bool {
	return strings.ContainsAny(t, `="(`) ||
		strings.Contains(t, "&&") ||
		strings.Contains(t, "||")
}

// urlHost 从 URL 取出主机名（去端口）；解析失败返回空串。
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

// isPlainDomain 判断是否是点分 ASCII 域名（非 IP、不含空格/中文）。
func isPlainDomain(t string) bool {
	if t == "" || !strings.Contains(t, ".") || net.ParseIP(t) != nil {
		return false
	}
	for _, r := range t {
		if r > unicode.MaxASCII || unicode.IsSpace(r) {
			return false
		}
		// 域名合法字符：字母数字、'-'、'.'
		if !(r == '.' || r == '-' || (r >= '0' && r <= '9') ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// ValidateDSL 验证 DSL 语法（简单检查）
func ValidateDSL(dsl string) error {
	// 检查是否包含未闭合引号
	if strings.Count(dsl, `"`)%2 != 0 {
		return fmt.Errorf("unclosed quotes")
	}
	// 检查是否包含不支持的运算符
	if strings.Contains(dsl, "&&") || strings.Contains(dsl, "||") {
		// 允许
	}
	return nil
}

// ExtractEngineExclusiveFields 提取平台独家字段
func ExtractEngineExclusiveFields(dsl string) map[string]map[string]string {
	out := make(map[string]map[string]string)
	// 正则匹配 engine::field="value"
	re := regexp.MustCompile(`(\w+)::(\w+)="([^"]*)"`)
	matches := re.FindAllStringSubmatch(dsl, -1)
	for _, m := range matches {
		if len(m) == 4 {
			engine, field, value := m[1], m[2], m[3]
			if _, ok := out[engine]; !ok {
				out[engine] = make(map[string]string)
			}
			out[engine][field] = value
		}
	}
	return out
}

// StripEngineExclusiveFields 移除平台独家字段，返回通用 DSL
func StripEngineExclusiveFields(dsl string) string {
	re := regexp.MustCompile(`\w+::\w+="[^"]*"\s*`)
	return re.ReplaceAllString(dsl, "")
}

// engineSyntaxProfile 描述某引擎查询语句的「运算符方言」（字段名映射另见 FieldMap）。
type engineSyntaxProfile struct {
	fieldSep  string // 字段与值的分隔符：fofa/hunter/zoomeye/zerozone="="，quake/shodan=":"
	and       string // 逻辑与
	or        string // 逻辑或（空白串表示该引擎不支持 OR，需拆查询，见 TranslateQueryMulti）
	notPrefix string // != 取反的前缀风格：quake="NOT "、shodan="-"；空=用中缀 "!="（fofa/hunter 系）
}

// engineProfiles 各引擎运算符方言。
var engineProfiles = map[string]engineSyntaxProfile{
	"fofa":     {fieldSep: "=", and: " && ", or: " || "},
	"hunter":   {fieldSep: "=", and: " && ", or: " || "},
	"zoomeye":  {fieldSep: "=", and: " && ", or: " || "},
	"zerozone": {fieldSep: "=", and: " && ", or: " || "},
	"quake":    {fieldSep: ":", and: " AND ", or: " OR ", notPrefix: "NOT "},
	"shodan":   {fieldSep: ":", and: " ", or: "", notPrefix: "-"}, // 空格=AND；不支持 OR（or 空→拆查询）
}

type queryTokenKind int

const (
	qtIdent  queryTokenKind = iota // 字段名或裸词
	qtValue                        // 引号字符串（含引号，原样保留）
	qtEq                           // =
	qtNeq                          // !=
	qtAnd                          // &&
	qtOr                           // ||
	qtLParen                       // (
	qtRParen                       // )
	qtSpace                        // 空白
)

type queryToken struct {
	kind queryTokenKind
	text string
}

// TranslateQuery 把「FOFA 风格 DSL」翻译成指定引擎的完整原生方言：
// 字段名（查 FieldMap）+ 分隔符（=↔:）+ 布尔运算符（&&↔AND/空格、||↔OR）全部翻译。
//
// 例：title="x" && body="y"
//   - quake  → title:"x" AND response:"y"
//   - hunter → web.title="x" && web.body="y"
//   - shodan → title:"x" html:"y"   （空格=AND；OR 会降级为空格，shodan 建议拆查询）
//
// 引号内的内容（含 = && || 空格）原样保留，不参与翻译。未知字段/引擎原样透传（零回归）。
// 约定输入为 FOFA 风格 DSL（=、&&、||、()、"value"）；!= 仅 fofa/hunter 系语义正确。
func TranslateQuery(dsl, engine string) string {
	prof, ok := engineProfiles[engine]
	if !ok {
		return dsl
	}
	fm := FieldMap[engine]
	toks := tokenizeQuery(dsl)
	fieldOps := markQueryFields(toks)

	// OR 不支持的引擎（or 为空，如 shodan）若仍含顶层 OR，用空格近似（AND 语义，会偏小）；
	// 调用方应优先用 TranslateQueryMulti 把顶层 OR 拆成多条独立查询。
	orRepl := prof.or
	if orRepl == "" {
		orRepl = " "
	}

	var b strings.Builder
	for i, tk := range toks {
		switch tk.kind {
		case qtIdent:
			if op, isField := fieldOps[i]; isField {
				name := tk.text
				if fm != nil {
					if mapped, ok := fm[strings.ToLower(tk.text)]; ok {
						name = mapped
					}
				}
				// != 且该引擎用前缀取反（quake "NOT "、shodan "-"）：前缀加在字段名前。
				if op == qtNeq && prof.notPrefix != "" {
					b.WriteString(prof.notPrefix)
				}
				b.WriteString(name)
				continue
			}
			b.WriteString(tk.text)
		case qtEq:
			b.WriteString(prof.fieldSep)
		case qtNeq:
			if prof.notPrefix != "" {
				b.WriteString(prof.fieldSep) // 前缀已加在字段前，这里只输出分隔符
			} else {
				b.WriteString("!=") // 中缀取反（fofa/hunter 系）
			}
		case qtAnd:
			b.WriteString(prof.and)
		case qtOr:
			b.WriteString(orRepl)
		case qtSpace:
			// 跳过原始空白：布尔运算符已自带空格，避免双空格。
		default: // qtValue / qtLParen / qtRParen
			b.WriteString(tk.text)
		}
	}
	return strings.TrimSpace(b.String())
}

// tokenizeQuery 把 DSL 拆成 token；引号字符串整体成一个 token（内部不解析）。
func tokenizeQuery(dsl string) []queryToken {
	var toks []queryToken
	i, n := 0, len(dsl)
	for i < n {
		c := dsl[i]
		switch {
		case c == '"':
			j := i + 1
			for j < n && dsl[j] != '"' {
				j++
			}
			if j < n {
				j++ // 含闭合引号
			}
			toks = append(toks, queryToken{qtValue, dsl[i:j]})
			i = j
		case c == ' ' || c == '\t':
			j := i
			for j < n && (dsl[j] == ' ' || dsl[j] == '\t') {
				j++
			}
			toks = append(toks, queryToken{qtSpace, dsl[i:j]})
			i = j
		case c == '&' && i+1 < n && dsl[i+1] == '&':
			toks = append(toks, queryToken{qtAnd, "&&"})
			i += 2
		case c == '|' && i+1 < n && dsl[i+1] == '|':
			toks = append(toks, queryToken{qtOr, "||"})
			i += 2
		case c == '!' && i+1 < n && dsl[i+1] == '=':
			toks = append(toks, queryToken{qtNeq, "!="})
			i += 2
		case c == '=':
			toks = append(toks, queryToken{qtEq, "="})
			i++
		case c == '(':
			toks = append(toks, queryToken{qtLParen, "("})
			i++
		case c == ')':
			toks = append(toks, queryToken{qtRParen, ")"})
			i++
		default:
			j := i
			for j < n && isQueryIdentByte(dsl[j]) {
				j++
			}
			if j == i {
				j++ // 跳过单个未识别字符
			}
			toks = append(toks, queryToken{qtIdent, dsl[i:j]})
			i = j
		}
	}
	return toks
}

// isQueryIdentByte 标识符/裸词允许的字节：除分隔/运算符/引号/空白外都算（含 UTF-8 多字节）。
func isQueryIdentByte(c byte) bool {
	switch c {
	case '"', '=', '!', '&', '|', '(', ')', ' ', '\t':
		return false
	}
	return true
}

// markQueryFields 标记哪些 ident 是「字段名」，并记录其运算符（= 或 !=）：
// 其后第一个非空白 token 是 qtEq/qtNeq 即视为字段名。
func markQueryFields(toks []queryToken) map[int]queryTokenKind {
	m := make(map[int]queryTokenKind)
	for i, tk := range toks {
		if tk.kind != qtIdent {
			continue
		}
		for j := i + 1; j < len(toks); j++ {
			if toks[j].kind == qtSpace {
				continue
			}
			if toks[j].kind == qtEq || toks[j].kind == qtNeq {
				m[i] = toks[j].kind
			}
			break
		}
	}
	return m
}

// splitTopLevelOr 按「顶层」|| 拆分 DSL（忽略括号内与引号内的 ||）。
func splitTopLevelOr(dsl string) []string {
	var parts []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(dsl); i++ {
		c := dsl[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case inQuote:
			// 引号内原样跳过
		case c == '(':
			depth++
		case c == ')':
			if depth > 0 {
				depth--
			}
		case c == '|' && i+1 < len(dsl) && dsl[i+1] == '|' && depth == 0:
			parts = append(parts, strings.TrimSpace(dsl[start:i]))
			i++ // 跳过第二个 '|'
			start = i + 1
		}
	}
	parts = append(parts, strings.TrimSpace(dsl[start:]))
	return parts
}

// TranslateQueryMulti 把 DSL 翻译成指定引擎的「一条或多条」原生查询。
// 对不支持 OR 的引擎（如 shodan），顶层 || 会被拆成多条独立查询，由调用方分别请求后合并；
// 其余引擎返回单条（与 TranslateQuery 一致）。
func TranslateQueryMulti(dsl, engine string) []string {
	prof, ok := engineProfiles[engine]
	if !ok {
		return []string{dsl}
	}
	if prof.or == "" { // 该引擎不支持 OR：拆顶层 ||
		if parts := splitTopLevelOr(dsl); len(parts) > 1 {
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if p == "" {
					continue
				}
				out = append(out, TranslateQuery(p, engine))
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return []string{TranslateQuery(dsl, engine)}
}

// BuildEngineQueries 是 BuildEngineQuery 的「多查询」版：
// 裸目标 / URL 返回单条；高级 DSL 对不支持 OR 的引擎（shodan）可能返回多条（顶层 OR 拆分）。
func BuildEngineQueries(engine, target string) []string {
	syn, ok := engineQuerySyntaxes[engine]
	if !ok {
		return []string{target}
	}
	t := strings.TrimSpace(target)
	if t == "" {
		return []string{target}
	}
	if strings.Contains(t, "://") {
		if host := urlHost(t); host != "" {
			return []string{syn.wrap(host)}
		}
		return []string{target}
	}
	if looksLikeEngineQuery(t) {
		return TranslateQueryMulti(t, engine)
	}
	return []string{syn.wrap(t)}
}
