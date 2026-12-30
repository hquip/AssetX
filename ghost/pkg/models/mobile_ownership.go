package models

import (
	"encoding/json"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// NormalizeCompanyName keeps legal suffixes and every word; it never uses substring matching.
func NormalizeCompanyName(value string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, norm.NFKC.String(strings.TrimSpace(value))))
}

func (a *Asset) AnnotateMobileOwnership(expected []string) {
	if a == nil || a.MobileAssetType() == "" {
		return
	}
	encoded, _ := json.Marshal(expected)
	a.WithRaw("ownership_expected_companies", string(encoded)).WithRaw("ownership_status", "pending").WithRaw("ownership_basis", "provider_company_missing")
	var owners []string
	_ = json.Unmarshal([]byte(a.Raw["provider_companies"]), &owners)
	if len(owners) == 0 {
		if name := strings.TrimSpace(a.Raw["provider_company"]); name != "" {
			owners = []string{name}
		}
	}
	if len(owners) > 0 {
		a.WithRaw("ownership_basis", "company_not_in_declared_scope")
	}
	if len(expected) == 0 {
		a.WithRaw("ownership_basis", "no_declared_company")
		return
	}
	for _, owner := range owners {
		for _, company := range expected {
			if NormalizeCompanyName(owner) != "" && NormalizeCompanyName(owner) == NormalizeCompanyName(company) {
				a.WithRaw("ownership_status", "matched").WithRaw("ownership_basis", "provider_company_exact").WithRaw("ownership_matched_company", owner)
				a.Org = owner
				return
			}
		}
	}
}
