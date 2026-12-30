// Package pivot derives provider-native, project-scoped fingerprint lookups.
package pivot

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/models"
)

type Query struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Kind     string   `json:"kind"`
	Value    string   `json:"value"`
	Query    string   `json:"query"`
	Sources  []string `json:"sources"`
	Scope    string   `json:"scope"`
}

var domainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)

func ValidRoot(value string) string {
	value = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(value, "*.")))
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil {
			value = parsed.Hostname()
		}
	}
	if net.ParseIP(value) != nil {
		return value
	}
	if !domainPattern.MatchString(value) || !strings.Contains(value, ".") || strings.Contains(value, "..") {
		return ""
	}
	return value
}

func Plan(assets []*models.Asset, roots []string, providers []string) []Query {
	configured := map[string]bool{}
	for _, provider := range providers {
		configured[provider] = true
	}
	byID := map[string]*Query{}
	add := func(provider, kind, value, expression, origin string) {
		if !configured[provider] || value == "" {
			return
		}
		for _, candidate := range roots {
			root := ValidRoot(candidate)
			if root == "" {
				continue
			}
			// Hunter's domain= is containment; local result filtering enforces
			// the actual domain boundary. Its domain.suffix is documented as a
			// main-domain search, so keep delegated project roots unchanged.
			scopeExpression := "domain=" + strconv.Quote(root)
			if net.ParseIP(root) != nil {
				scopeExpression = "ip=" + strconv.Quote(root)
			}
			query := "(" + expression + ") && (" + scopeExpression + ")"
			if provider == "shodan" {
				field := "hostname"
				if net.ParseIP(root) != nil {
					field = "ip"
				}
				query = expression + " " + field + ":" + strconv.Quote(root)
			}
			hash := sha256.Sum256([]byte(provider + "|" + query))
			id := hex.EncodeToString(hash[:])
			item := byID[id]
			if item == nil {
				item = &Query{ID: id, Provider: provider, Kind: kind, Value: value, Query: query, Scope: root}
				byID[id] = item
			}
			if origin != "" {
				found := false
				for _, source := range item.Sources {
					if source == origin {
						found = true
						break
					}
				}
				if !found {
					item.Sources = append(item.Sources, origin)
				}
			}
		}
	}
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		origin := asset.URL
		if origin == "" {
			origin = asset.Host
		}
		if _, err := strconv.ParseInt(asset.FaviconHash, 10, 32); err == nil {
			// This is Ghost's MMH3 hash. Hunter's web.icon uses a different
			// icon identifier; never send the MMH3 value as a Hunter icon.
			add("fofa", "favicon", asset.FaviconHash, "icon_hash="+strconv.Quote(asset.FaviconHash), origin)
			add("shodan", "favicon", asset.FaviconHash, "http.favicon.hash:"+asset.FaviconHash, origin)
		}
		if serial := asset.Raw["cert_serial"]; serial != "" {
			if _, err := hex.DecodeString(serial); err == nil {
				add("fofa", "certificate_serial", serial, "cert.sn="+strconv.Quote(serial), origin)
			}
			// Ghost's HTTP probe stores the serial in hexadecimal. Hunter's
			// official syntax reference uses a decimal certificate serial:
			// https://hunter.qianxin.com/api/syntax (cert.serial_number).
			if !strings.ContainsAny(serial, "+-_ \t\r\n") {
				if number, ok := new(big.Int).SetString(serial, 16); ok && number.Sign() > 0 {
					decimal := number.String()
					add("hunter", "certificate_serial", decimal, "cert.serial_number="+strconv.Quote(decimal), origin)
				}
			}
		}
		if hash := asset.Raw["cert_sha1"]; len(hash) == 40 {
			if _, err := hex.DecodeString(hash); err == nil {
				add("shodan", "certificate_sha1", hash, "ssl.cert.fingerprint:"+hash, origin)
			}
		}
		// Hunter documents cert.sha-1/cert.sha-256 as certificate signature
		// hashes, without specifying the bytes hashed. Ghost hashes DER;
		// leave these unmapped until compatible semantics are verified.
		for _, reference := range strings.Split(asset.Raw["javascript_paths"], "\n") {
			parsed, err := url.Parse(reference)
			if err != nil {
				continue
			}
			path := parsed.Path
			if !strings.HasSuffix(strings.ToLower(path), ".js") && !strings.HasSuffix(strings.ToLower(path), ".mjs") {
				continue
			}
			if strings.ContainsAny(path, "\r\n\x00") {
				continue
			}
			add("fofa", "javascript_path", path, "body="+strconv.Quote(path), origin)
			// Hunter indexes references in the served HTML with web.body;
			// this is a substring lookup, not a JavaScript-content search.
			add("hunter", "javascript_path", path, "web.body="+strconv.Quote(path), origin)
		}
	}
	var out []Query
	for _, item := range byID {
		sort.Strings(item.Sources)
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
