package core

import (
	"testing"

	"github.com/hquip/agent_ai/pkg/models"
)

func TestDedupMergeInitializesRawMap(t *testing.T) {
	assets := []*models.Asset{
		models.NewAsset().WithHost("example.com").WithSource("a"),
		models.NewAsset().WithHost("example.com").WithSource("b").WithRaw("k", "v"),
	}

	out, stats := DedupWithStats(assets, KeySmart)
	if len(out) != 1 {
		t.Fatalf("expected 1 deduped asset, got %d", len(out))
	}
	if stats.MergedGroups != 1 {
		t.Fatalf("expected 1 merged group, got %d", stats.MergedGroups)
	}
	if out[0].Raw == nil || out[0].Raw["k"] != "v" {
		t.Fatalf("expected merged raw k=v, got %#v", out[0].Raw)
	}
}

func TestHiddenMetadataSurvivesEveryDedupStrategy(t *testing.T) {
	assets := []*models.Asset{
		{Domain: "example.com", Host: "example.com", IP: "203.0.113.10", Source: "dnsrecord", Tags: []string{"auto-active", "dns-record"}, Raw: map[string]string{"dedup_key": "dnsrecord|example.com|a|203.0.113.10"}},
		{Domain: "example.com", Host: "example.com", IP: "203.0.113.10", Source: "dnsrecord", Tags: []string{"auto-active", "dns-record"}, Raw: map[string]string{"dedup_key": "dnsrecord|example.com|mx|mail.example.net"}},
		{Domain: "example.com", Source: "dnsrecord_token", Tags: []string{"auto-active", "dns-token"}, Raw: map[string]string{"dedup_key": "dnsrecord_token|example.com|google|token|one"}},
	}
	strategies := []KeyStrategy{KeySmart, KeyIPPort, KeyIP, KeyDomain, KeyURL, KeyHostPort}
	for _, strategy := range strategies {
		out, stats := DedupWithStats(assets, strategy)
		if len(out) != len(assets) || stats.DroppedNoKey != 0 {
			t.Fatalf("strategy %s dropped hidden metadata: out=%d dropped=%d", strategy, len(out), stats.DroppedNoKey)
		}
	}
	out, stats := DedupCustom(assets, []string{"host", "port"})
	if len(out) != len(assets) || stats.DroppedNoKey != 0 {
		t.Fatalf("custom strategy dropped hidden metadata: out=%d dropped=%d", len(out), stats.DroppedNoKey)
	}
}
