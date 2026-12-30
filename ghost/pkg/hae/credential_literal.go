package hae

import "strings"

// HasCloudCredentialSecret shares the rule engine's placeholder rejection.
// An access-key identifier by itself is not sufficient secret evidence.
func HasCloudCredentialSecret(text string, allowBare ...bool) bool {
	for _, matched := range extractCloudCredentialMatches(text, 0) {
		if matched.kind == "secret_key" && (len(allowBare) == 0 || allowBare[0] || strings.ContainsAny(matched.text, "\"'")) {
			return true
		}
	}
	return false
}
