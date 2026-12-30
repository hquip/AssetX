package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBDZiyiSharedCookieResolvesWithoutDuplicateStorage(t *testing.T) {
	for _, input := range []string{
		"sources:\n  bdziyi:\n    cookie: session=shared\n  bdziyi_ze:\n    max_pages: 5\n    page_size: 200\n",
		"bdziyi:\n  cookie: session=shared\nsources:\n  bdziyi_ze:\n    max_pages: 5\n    page_size: 200\n",
		"sources:\n  bdziyi_ze:\n    cookie: session=shared\n    max_pages: 5\n    page_size: 200\n",
		"cookies:\n  bdziyi: session=shared\nsources:\n  bdziyi_ze:\n    max_pages: 5\n    page_size: 200\n",
	} {
		cfg, err := LoadFromFile(writeTempConfig(t, input))
		if err != nil {
			t.Fatal(err)
		}
		resolved := cfg.ResolvedSourceConfigs()
		for _, mode := range []string{"bdziyi_fofa", "bdziyi_ze", "bdziyi_icp"} {
			if resolved[mode].(map[string]any)["cookie"] != "session=shared" {
				t.Fatalf("missing shared Cookie for %s", mode)
			}
		}
		if cfg.GetSourceConfig("bdziyi_ze")["max_pages"] != 5 || cfg.GetSourceConfig("bdziyi_ze")["page_size"] != 200 {
			t.Fatal("mode-specific paging was lost")
		}
		path := filepath.Join(t.TempDir(), "saved.yaml")
		if err := cfg.SaveToFile(path); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		if strings.Count(string(data), "session=shared") != 1 {
			t.Fatal("configuration duplicated the shared Cookie")
		}
	}
}

func TestBDZiyiExplicitSharedCookieOverridesLegacyAndClearDoesNotReviveIt(t *testing.T) {
	cfg := &Config{Sources: map[string]any{
		"bdziyi":    map[string]any{"cookie": "session=new"},
		"bdziyi_ze": map[string]any{"cookie": "session=old", "cookies": map[string]any{"bdziyi": "fallback-old"}, "max_pages": 5},
	}}
	if cfg.GetSourceConfig("bdziyi_ze")["cookie"] != "session=new" {
		t.Fatal("old per-mode credential overrides the shared Cookie")
	}
	cfg.Sources["bdziyi"].(map[string]any)["cookie"] = ""
	resolved := cfg.GetSourceConfig("bdziyi_ze")
	if resolved["cookie"] != "" || resolved["cookies"].(map[string]any)["bdziyi"] != "" {
		t.Fatal("cleared shared Cookie revived a legacy fallback")
	}
	if cfg.Sources["bdziyi_ze"].(map[string]any)["cookie"] != "session=old" {
		t.Fatal("runtime resolution mutated the original configuration")
	}
}
