package pivot

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/models"
)

// AssetURL supplies an address for native provider records that have no URL.
// Hunter returns domain/IP, protocol and port as separate fields.
func AssetURL(asset *models.Asset) string {
	if asset == nil {
		return ""
	}
	if asset.URL != "" {
		return asset.URL
	}
	host := asset.Host
	if host == "" {
		host = asset.Domain
	}
	if host == "" {
		host = asset.IP
	}
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		host = strings.Trim(host, "[]")
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	scheme := "http"
	if strings.EqualFold(asset.Protocol, "https") {
		scheme = "https"
	}
	address := scheme + "://" + host
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	if parsed.Port() == "" && asset.Port > 0 && asset.Port <= 65535 {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), strconv.Itoa(asset.Port))
	}
	return parsed.String()
}

// Lookup applies the same local scope policy to mocked and native searches,
// including partial results returned with an error.
func Lookup(ctx context.Context, query Query, search func(context.Context, Query) ([]*models.Asset, error), allow func(string) bool) ([]*models.Asset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	found, err := search(ctx, query)
	return FilterResults(found, query, allow), err
}

// FilterResults also rechecks cached results against the current project scope.
func FilterResults(found []*models.Asset, query Query, allow func(string) bool) []*models.Asset {
	var batch []*models.Asset
	for _, asset := range found {
		if asset == nil || allow == nil || !allow(AssetURL(asset)) {
			continue
		}
		if asset.Raw == nil {
			asset.Raw = map[string]string{}
		}
		asset.Raw["pivot_provider"] = query.Provider
		asset.Raw["pivot_kind"] = query.Kind
		asset.Raw["pivot_value"] = query.Value
		asset.Raw["pivot_query_id"] = query.ID
		asset.Raw["pivot_sources"] = strings.Join(query.Sources, "\n")
		if !slices.Contains(asset.Tags, "fingerprint-pivot") {
			asset.Tags = append(asset.Tags, "fingerprint-pivot")
		}
		batch = append(batch, asset)
	}
	return batch
}
