package server

import (
	"github.com/hquip/agent_ai/pkg/config"
	"testing"
)

func TestWaybackBatchingIsExplicitForDurableCampaigns(t *testing.T) {
	srv := &server{cfg: &config.Config{}}
	t.Setenv("GHOST_WAYBACK_BATCH_PAGES", "")
	plain := srv.buildRunnerConfigOpts([]string{"wayback"}, 0, false)
	if options, ok := plain.SourceConfigs["wayback"].(map[string]any); ok && options["continuation_pages"] != nil {
		t.Fatal("manual collection was implicitly split")
	}
	t.Setenv("GHOST_WAYBACK_BATCH_PAGES", "20")
	batched := srv.buildRunnerConfigOpts([]string{"wayback", "wayback_params"}, 0, false)
	for _, name := range []string{"wayback", "wayback_params"} {
		options, _ := batched.SourceConfigs[name].(map[string]any)
		if options["continuation_pages"] != 20 {
			t.Fatalf("durable campaign source not bounded: %s %+v", name, options)
		}
	}
}
