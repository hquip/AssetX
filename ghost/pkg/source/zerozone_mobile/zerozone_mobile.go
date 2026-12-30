package zerozone_mobile

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/engine/zerozone"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"github.com/hquip/agent_ai/pkg/source/engine_adapter"
)

// Source reuses the existing 0.zone credentials, but only queries the official app module.
type Source struct {
	*engine_adapter.Adapter
	zero         mobileClient
	kind         string
	mode         string
	companies    []string
	companyCache map[string][]*models.Asset
}

type mobileClient interface {
	DomainCompanies(context.Context, string) ([]string, error)
	SearchMobile(context.Context, string, string, ...engine.SearchOption) ([]*models.Asset, error)
}

func New() *Source {
	z := zerozone.NewZeroZone()
	return &Source{Adapter: engine_adapter.New("zerozone_mobile", z), zero: z, kind: "all"}
}

func (s *Source) SetConfig(cfg map[string]any) error {
	s.companies = nil
	s.companyCache = make(map[string][]*models.Asset)
	s.mode, _ = cfg["query_mode"].(string)
	switch names := cfg["expected_companies"].(type) {
	case []string:
		s.companies = append([]string(nil), names...)
	case []any:
		for _, name := range names {
			if value, ok := name.(string); ok {
				s.companies = append(s.companies, value)
			}
		}
	}
	if kind, ok := cfg["asset_type"].(string); ok && kind != "" {
		s.kind = kind
	}
	if s.kind != "all" && s.kind != "app" && s.kind != "miniapp" && s.kind != "wechat" {
		return fmt.Errorf("invalid mobile asset type")
	}
	return s.Adapter.SetConfig(cfg)
}

func (s *Source) Search(ctx context.Context, query string, opts ...source.SearchOption) ([]*models.Asset, error) {
	cfg := &source.SearchConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if s.mode != "project_domains" {
		assets, err := s.zero.SearchMobile(ctx, query, s.kind, engine.WithMaxTotal(cfg.MaxAssets))
		for _, asset := range assets {
			asset.AnnotateMobileOwnership(s.companies)
		}
		return assets, err
	}
	companies, lookupErr := s.zero.DomainCompanies(ctx, query)
	if len(companies) == 0 {
		if lookupErr != nil {
			return nil, lookupErr
		}
		return nil, fmt.Errorf("根域名 %s 未查到明确公司主体，不能将关键词相似结果当作该公司的应用", query)
	}
	expected := append(append([]string(nil), companies...), s.companies...)
	domainCompanies := make(map[string]bool)
	for _, name := range companies {
		domainCompanies[models.NormalizeCompanyName(name)] = true
	}
	var out []*models.Asset
	var failures []error
	seen := make(map[string]bool)
	if lookupErr != nil {
		failures = append(failures, lookupErr)
	}
	for _, company := range expected {
		remaining := 0
		if cfg.MaxAssets > 0 {
			remaining = cfg.MaxAssets - len(out)
			if remaining <= 0 {
				break
			}
		}
		cacheKey := models.NormalizeCompanyName(company)
		assets, cached := s.companyCache[cacheKey]
		var err error
		if !cached || cfg.MaxAssets > 0 {
			assets, err = s.zero.SearchMobile(ctx, "company==="+strconv.Quote(company), s.kind, engine.WithMaxTotal(remaining))
			if err == nil && cfg.MaxAssets == 0 {
				s.companyCache[cacheKey] = assets
			}
		}
		if err != nil {
			failures = append(failures, err)
		}
		for _, asset := range assets {
			copyAsset := *asset
			copyAsset.Raw = make(map[string]string, len(asset.Raw))
			for k, v := range asset.Raw {
				copyAsset.Raw[k] = v
			}
			copyAsset.AnnotateMobileOwnership(expected)
			copyAsset.WithRaw("ownership_seed_domain", strings.TrimSpace(query)).WithRaw("company_discovery_source", "zerozone-domain")
			copyAsset.WithRaw("company_discovery_basis", "exact_domain_company_record")
			if !domainCompanies[models.NormalizeCompanyName(company)] {
				copyAsset.WithRaw("company_discovery_source", "declared_company_scope").WithRaw("company_discovery_basis", "explicit_company_scope")
			}
			if !seen[copyAsset.Key()] {
				seen[copyAsset.Key()] = true
				out = append(out, &copyAsset)
			}
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
	return out, errors.Join(failures...)
}
