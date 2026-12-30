package hae

import (
	"regexp"
	"strings"
)

const cloudCredentialFields = `(?:aws[_-]?access[_-]?key[_-]?id|aws[_-]?secret[_-]?access[_-]?key|access[_-]?key(?:[_-]?(?:id|secret))?|secret[_-]?(?:access[_-]?)?key|secret[_-]?id|ak|sk)`

var cloudQuotedAssignment = regexp.MustCompile(`(?i)\b(` + cloudCredentialFields + `)\b["']?\s*[:=]\s*(["'])([A-Za-z0-9/+._=-]{16,128})(["'])`)
var cloudEnvironmentAssignment = regexp.MustCompile(`(?im)^[\t ]*(?:export[\t ]+)?(` + cloudCredentialFields + `)[\t ]*=[\t ]*([A-Za-z0-9/+._=-]{16,128})[\t ]*(?:#[^\r\n]*)?$`)
var cloudStandaloneAccessID = regexp.MustCompile(`\bLTAI[A-Za-z0-9]{12,20}\b`)

type cloudCredentialMatch struct {
	text  string
	kind  string
	value string
}

func cloudCredentialKind(field string) string {
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(field))
	switch normalized {
	case "accesskeysecret", "awssecretaccesskey", "secretaccesskey", "secretkey", "sk":
		return "secret_key"
	default:
		return "access_key_id"
	}
}

func usableCloudLiteral(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{"your_", "your-", "example", "placeholder", "replace_me", "replace-me", "dummy", "sample", "process.env", "import.meta.env", "config.", "configuration.", "credentials.", "settings.", "options.", "this.", "1234567890", "0123456789", "abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	normalized := strings.NewReplacer("_", "", "-", "").Replace(lower)
	for _, name := range []string{"accesskeyid", "accesskeysecret", "awsaccesskeyid", "awssecretaccesskey", "secretaccesskey", "secretkey", "secretid"} {
		if normalized == name {
			return false
		}
	}
	characters := map[rune]bool{}
	for _, character := range value {
		characters[character] = true
	}
	return len(characters) >= 6
}

func extractCloudCredentialMatches(text string, limit int) []cloudCredentialMatch {
	// Embedded JSON strings often escape quotes in the already fetched JS.
	text = strings.NewReplacer(`\"`, `"`, `\'`, `'`).Replace(text)
	result := []cloudCredentialMatch{}
	seen := map[string]bool{}
	literalValues := map[string]bool{}
	add := func(raw, field, value string) {
		if limit > 0 && len(result) >= limit || !usableCloudLiteral(value) {
			return
		}
		kind := cloudCredentialKind(field)
		identity := kind + ":" + value
		if seen[identity] {
			return
		}
		seen[identity] = true
		result = append(result, cloudCredentialMatch{text: strings.TrimSpace(raw), kind: kind, value: value})
		literalValues[value] = true
	}
	for _, matched := range cloudQuotedAssignment.FindAllStringSubmatch(text, -1) {
		if matched[2] == matched[4] {
			add(matched[0], matched[1], matched[3])
		}
	}
	for _, matched := range cloudEnvironmentAssignment.FindAllStringSubmatch(text, -1) {
		add(matched[0], matched[1], matched[2])
	}
	for _, matched := range cloudStandaloneAccessID.FindAllString(text, -1) {
		if !literalValues[matched] {
			add(matched, "accessKeyId", matched)
		}
	}
	return result
}
