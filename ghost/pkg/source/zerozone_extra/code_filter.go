package zerozone_extra

import (
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/hquip/agent_ai/pkg/hae"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/tidwall/gjson"
	"golang.org/x/crypto/ssh"
)

const codeAuthFields = `(?:api[_-]?key|api[_-]?token|client[_-]?secret|access[_-]?token|auth[_-]?token|bearer[_-]?token|token|secret[_-]?key|secret|(?:db[_-]?)?password|passwd|authorization|(?:db[_-]?)?username|user|login)`

var codeQuotedCredential = regexp.MustCompile(`(?i)\b(` + codeAuthFields + `)\b["']?\s*[:=]\s*(["'])([^"'\r\n]*)(["'])`)
var codeScalarCredential = regexp.MustCompile(`(?im)^[\t ]*(?:export[\t ]+)?(` + codeAuthFields + `)[\t ]*[:=][\t ]*([^\s"'#,;]+)[\t ]*(?:#[^\r\n]*)?$`)
var codeConnection = regexp.MustCompile(`(?i)(?:mongodb(?:\+srv)?|mysql|postgres(?:ql)?|redis|amqp(?:s)?)://[^\s"'<>]+`)
var codePEM = regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{128,}\s+-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
var codeScopeClause = regexp.MustCompile(`(?i)(?:^|\|\|)keyword==["']?([a-z0-9._-]+)["']?`)

func scopedImportantCode(row gjson.Result, query string) (string, []string) {
	clauses := codeScopeClause.FindAllStringSubmatch(query, -1)
	if len(clauses) == 0 {
		return importantCode(row, query)
	}
	body := ""
	for _, clause := range clauses {
		content, findings := importantCode(row, clause[1])
		body = content
		if len(findings) > 0 {
			return content, findings
		}
	}
	return body, nil
}

func plausibleCodeLiteral(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 12 {
		return false
	}
	if strings.Contains(value, "://") {
		return false
	}
	if strings.Contains(value, "${") || strings.Contains(value, "{{") || strings.Contains(value, "$(") || strings.ContainsAny(value, "<>*") {
		return false
	}
	if value == strings.ToUpper(value) && strings.Contains(value, "_") && !strings.ContainsAny(value, "0123456789") {
		return false
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{"example", "sample", "placeholder", "your_", "your-", "replace", "dummy", "testtoken", "changeme", "process.env", "import.meta.env", "config.", "settings.", "credentials.", "options.", "this.", "1234567890", "0123456789", "abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	unique := map[rune]bool{}
	for _, r := range value {
		unique[r] = true
	}
	return len(unique) >= 6
}

func realAccountScalar(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 3 || strings.ContainsAny(value, "$%{}()") {
		return false
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{"example", "sample", "placeholder", "your_", "replace", "dummy", "changeme", "process.env", "import.meta.env", "config.", "settings.", "credentials.", "this.", "redacted"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	for _, word := range []string{"username", "password", "passwd", "api_key", "api_token", "token", "secret", "none", "null", "undefined", "string"} {
		if lower == word {
			return false
		}
	}
	// Bare configuration aliases such as DB_PASSWORD are references, not values.
	if value == strings.ToUpper(value) && strings.Contains(value, "_") && !strings.ContainsAny(value, "0123456789") {
		return false
	}
	return true
}

type codeAssignment struct {
	field, value string
	position     int
}

func codeCredentialFindings(body string, scalarAllowed bool) []string {
	body = strings.NewReplacer(`\"`, `"`, `\'`, `'`).Replace(body)
	assignments := []codeAssignment{}
	for _, match := range codeQuotedCredential.FindAllStringSubmatchIndex(body, -1) {
		if body[match[4]:match[5]] != body[match[8]:match[9]] {
			continue
		}
		assignments = append(assignments, codeAssignment{body[match[2]:match[3]], body[match[6]:match[7]], match[0]})
	}
	if scalarAllowed {
		for _, match := range codeScalarCredential.FindAllStringSubmatchIndex(body, -1) {
			assignments = append(assignments, codeAssignment{body[match[2]:match[3]], body[match[4]:match[5]], match[0]})
		}
	}
	findings := []string{}
	seen := map[string]bool{}
	add := func(kind string) {
		if !seen[kind] {
			findings = append(findings, kind)
			seen[kind] = true
		}
	}
	for _, item := range assignments {
		field := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(item.field))
		if strings.Contains(field, "user") || field == "login" {
			continue
		}
		if strings.Contains(field, "password") || field == "passwd" {
			if !realAccountScalar(item.value) {
				continue
			}
			for _, user := range assignments {
				userField := strings.ToLower(user.field)
				if !(strings.Contains(userField, "user") || userField == "login") || !realAccountScalar(user.value) {
					continue
				}
				distance := item.position - user.position
				if distance < 0 {
					distance = -distance
				}
				if distance <= 1024 {
					add("account_password_literal")
					break
				}
			}
			if plausibleCodeLiteral(item.value) {
				add("password_literal")
			}
		} else {
			value := strings.TrimSpace(item.value)
			if len(value) > 7 && strings.EqualFold(value[:7], "Bearer ") {
				value = strings.TrimSpace(value[7:])
			}
			if plausibleCodeLiteral(value) {
				add("api_credential_literal")
			}
		}
	}
	return findings
}

func importantCode(row gjson.Result, target string) (string, []string) {
	parts := []string{}
	for _, key := range []string{"code_detail", "content", "body", "snippet", "text", "detail", "content_text"} {
		if value := row.Get(key); value.Exists() {
			parts = append(parts, value.String())
		}
	}
	body := strings.Join(parts, "\n")
	if body == "" {
		return "", nil
	}
	root := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), "*."), ".")
	if strings.Contains(root, "://") {
		if u, err := url.Parse(root); err == nil {
			root = u.Hostname()
		}
	}
	isRoot := strings.Contains(root, ".") && !strings.ContainsAny(root, " /=:\"'&|")
	related := false
	if isRoot {
		re := regexp.MustCompile(`(?i)(?:^|[^a-z0-9-])(?:[a-z0-9-]+\.)*` + regexp.QuoteMeta(root) + `(?:$|[^a-z0-9.-])`)
		related = re.MatchString(body)
	} else {
		owners := row.Get("company")
		if owners.IsArray() {
			for _, owner := range owners.Array() {
				if models.NormalizeCompanyName(owner.String()) == models.NormalizeCompanyName(target) {
					related = true
				}
			}
		}
		if owners.Type == gjson.String {
			related = models.NormalizeCompanyName(owners.String()) == models.NormalizeCompanyName(target)
		}
	}
	if !related {
		return body, nil
	}
	findings := []string{}
	filename := strOr(row, "name", "file_name", "path", "url")
	if parsed, err := url.Parse(filename); err == nil && parsed.Path != "" {
		filename = parsed.Path
	}
	scalarAllowed := true
	for _, extension := range []string{".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".py", ".rb", ".php", ".cs", ".c", ".cpp", ".h", ".swift", ".kt"} {
		if strings.ToLower(path.Ext(filename)) == extension {
			scalarAllowed = false
			break
		}
	}
	if hae.HasCloudCredentialSecret(body, scalarAllowed) {
		findings = append(findings, "cloud_credential_literal")
	}
	findings = append(findings, codeCredentialFindings(body, scalarAllowed)...)
	for _, encoded := range codePEM.FindAllString(body, -1) {
		block, _ := pem.Decode([]byte(encoded))
		if block == nil {
			continue
		}
		valid := false
		if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			valid = true
		}
		if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			valid = true
		}
		if _, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			valid = true
		}
		if _, err := ssh.ParseRawPrivateKey([]byte(encoded)); err == nil {
			valid = true
		}
		if valid {
			findings = append(findings, "private_key_content")
			break
		}
	}
	for _, raw := range codeConnection.FindAllString(body, -1) {
		u, err := url.Parse(raw)
		if err != nil || u.User == nil {
			continue
		}
		password, ok := u.User.Password()
		if ok && realAccountScalar(password) && realAccountScalar(u.User.Username()) {
			findings = append(findings, "authenticated_connection_string")
			break
		}
	}
	return body, findings
}
