package zerozone

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
)

// DomainCompanies looks up the exact root/www record, not reverse-IP or neighbouring companies.
func (z *ZeroZone) DomainCompanies(ctx context.Context, root string) ([]string, error) {
	if z.client == nil {
		z.buildClient()
	}
	var failures []error
	for _, host := range []string{root, "www." + root} {
		cfg := &engine.SearchConfig{Size: defaultSize, Timeout: z.Timeout()}
		assets, err := z.fetchType(ctx, "domain", "domain==="+strconv.Quote(host), cfg, make(map[string]struct{}), 0, "")
		if err != nil {
			failures = append(failures, err)
		}
		var out []string
		seen := make(map[string]bool)
		for _, asset := range assets {
			if !strings.EqualFold(strings.TrimSuffix(asset.Host, "."), host) {
				continue
			}
			var names []string
			_ = json.Unmarshal([]byte(asset.Raw["provider_companies"]), &names)
			for _, name := range names {
				key := models.NormalizeCompanyName(name)
				if key != "" && !seen[key] {
					seen[key] = true
					out = append(out, name)
				}
			}
		}
		if len(out) > 0 {
			return out, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.Join(failures...)
}
