package server

import (
	"strings"

	"github.com/hquip/agent_ai/pkg/core"
)

// Reconcile pivots before any active request. A certificate name is evidence,
// and does not expand the scope supplied by the project or the current run.
func scopeChainPivots(pv chainPivots, targets []string, scopes []core.ProjectScope) (chainPivots, func(string) bool) {
	allow := veoScopePolicy(targets, scopes, true)
	allowHost := func(host string) bool { return allow("https://" + host + "/") }
	for h := range pv.Hosts {
		if !allowHost(h) {
			delete(pv.Hosts, h)
		}
	}
	for h := range pv.SANs {
		if !allowHost(h) {
			delete(pv.SANs, h)
		}
	}
	for u := range pv.URLs {
		if !allow(u) {
			delete(pv.URLs, u)
		}
	}
	for ip := range pv.IPs {
		if !allowHost(ip) {
			delete(pv.IPs, ip)
			delete(pv.IPRoots, ip)
		}
	}
	// Never promote a delegated subdomain to its registrable parent. An exact
	// host (represented by a descendant exclusion) has no enumeration root.
	pv.Roots = map[string]struct{}{}
	for _, target := range targets {
		host := veoScopeHost(target)
		if host != "" && allowHost("ghost-scope-check."+host) {
			pv.Roots[host] = struct{}{}
		}
	}
	return pv, allow
}

func chainScopeURL(allow func(string) bool, raw string) bool {
	if allow == nil {
		return true
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw + "/"
	}
	return allow(raw)
}
