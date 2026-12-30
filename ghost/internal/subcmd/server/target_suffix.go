package server

import (
	"golang.org/x/net/publicsuffix"
	"net"
	"net/url"
	"strings"
)

// Public suffixes imported as roots (for example co.th) would query every
// tenant/country rather than the company's assets. Queries and IPs are intact.
func isPublicSuffixTarget(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") {
		u, err := url.Parse(value)
		if err != nil {
			return false
		}
		value = u.Hostname()
	}
	if strings.ContainsAny(value, " =\"'/:\\") {
		return false
	}
	value = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(value, "*."), "."))
	if value == "" || net.ParseIP(value) != nil {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(value)
	return icann && suffix == value
}
