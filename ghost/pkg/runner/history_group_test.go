package runner

import (
	"context"
	"github.com/hquip/agent_ai/pkg/models"
	"github.com/hquip/agent_ai/pkg/source"
	"sync"
	"testing"
)

type groupedHistorySource struct {
	*source.BaseSource
	calls []string
}

func (s *groupedHistorySource) Accepts() []string { return []string{"domain"} }
func (s *groupedHistorySource) Search(ctx context.Context, target string, _ ...source.SearchOption) ([]*models.Asset, error) {
	s.calls = append(s.calls, target)
	return []*models.Asset{models.NewAsset().WithURL("https://other.example.test/api/new")}, nil
}
func TestHistoryRootQueryRunsOnceForDifferentSitesAndPorts(t *testing.T) {
	s := &groupedHistorySource{BaseSource: source.NewBaseSource("commoncrawl")}
	cfg := &Config{EnabledSources: []string{"commoncrawl"}, HistoricalRoots: []string{"example.test"}, HistoricalQueries: &sync.Map{}, MaxConcurrency: 1}
	r := NewRunner(cfg, map[string]source.Source{"commoncrawl": s})
	a, err := r.Run(context.Background(), "https://a.example.test:8443/")
	if err != nil || len(a) != 1 {
		t.Fatal(err)
	}
	b, err := r.Run(context.Background(), "http://b.example.test:9002/")
	if err != nil || len(b) != 0 || len(s.calls) != 1 || s.calls[0] != "example.test" {
		t.Fatalf("root duplicated: %v %v %v", s.calls, b, err)
	}
}
