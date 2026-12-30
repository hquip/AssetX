package zerozone_mobile

import (
	"context"
	"errors"
	"testing"

	"github.com/hquip/agent_ai/pkg/engine"
	"github.com/hquip/agent_ai/pkg/models"
)

type fixtureMobileClient struct {
	calls int
	fail  bool
}

func (*fixtureMobileClient) DomainCompanies(context.Context, string) ([]string, error) {
	return []string{"Owner LLC"}, nil
}
func (c *fixtureMobileClient) SearchMobile(_ context.Context, query, kind string, _ ...engine.SearchOption) ([]*models.Asset, error) {
	c.calls++
	assets := []*models.Asset{models.NewAsset().WithRaw("asset_type", "miniapp").WithRaw("appid", "wxfixture").WithRaw("provider_company", "Owner LLC")}
	if query != `company==="Owner LLC"` || kind != "miniapp" {
		return nil, errors.New("incorrect exact company query")
	}
	if c.fail {
		return assets, errors.New("provider quota")
	}
	return assets, nil
}

func TestDomainPipelineRetainsEvidenceAndReusesCompanyResults(t *testing.T) {
	s := New()
	if err := s.SetConfig(map[string]any{"query_mode": "project_domains", "asset_type": "miniapp", "key": "fixture"}); err != nil {
		t.Fatal(err)
	}
	client := &fixtureMobileClient{}
	s.zero = client
	first, err := s.Search(context.Background(), "one.test")
	if err != nil || len(first) != 1 {
		t.Fatalf("first=%v err=%v", first, err)
	}
	second, err := s.Search(context.Background(), "two.test")
	if err != nil || len(second) != 1 || client.calls != 1 {
		t.Fatalf("second=%v calls=%d err=%v", second, client.calls, err)
	}
	if first[0].Raw["ownership_seed_domain"] != "one.test" || second[0].Raw["ownership_seed_domain"] != "two.test" || second[0].Raw["ownership_status"] != "matched" {
		t.Fatal("domain provenance overwritten or ownership missing")
	}
}

func TestDomainPipelinePushablePartialResultsStillHaveOwnership(t *testing.T) {
	s := New()
	_ = s.SetConfig(map[string]any{"query_mode": "project_domains", "asset_type": "miniapp", "key": "fixture"})
	s.zero = &fixtureMobileClient{fail: true}
	assets, err := s.Search(context.Background(), "root.test")
	if err == nil || len(assets) != 1 || assets[0].Raw["ownership_status"] != "matched" {
		t.Fatalf("partial results lost: %v %v", assets, err)
	}
}
