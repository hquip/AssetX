package bdziyi

import (
	"github.com/hquip/agent_ai/pkg/config"
	"testing"
)

func TestAllAdaptersUseSingleSharedCookie(t *testing.T) {
	cfg := &config.Config{Sources: map[string]any{"bdziyi": map[string]any{"cookie": "session=shared"}}}
	for _, mode := range []string{"fofa", "ze", "icp"} {
		src := NewBDZiyi(mode)
		if err := src.SetConfig(cfg.GetSourceConfig(src.Name())); err != nil {
			t.Fatal(err)
		}
		if src.cookie() != "session=shared" {
			t.Fatalf("%s did not consume the shared Cookie", mode)
		}
	}
}
