package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

// Style A（嵌套）：runner.enabled / runner.max_concurrency / runner.user_agent
// 必须被真正解析进来。这是 README / config.empty.yaml 推荐的主格式，
// 之前因 viper.Unmarshal 忽略 yaml tag 而静默失效。
func TestLoadFromFile_NestedRunner(t *testing.T) {
	p := writeTempConfig(t, `
runner:
  enabled:
    - rdap
    - ct_log
    - wayback
  proxy: "http://127.0.0.1:7890"
  user_agent: "Ghost-Go/1.0"
  max_concurrency: 7
  timeout: 45
`)
	cfg, err := LoadFromFile(p)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	wantSources := []string{"rdap", "ct_log", "wayback"}
	if len(cfg.Runner.EnabledSources) != len(wantSources) {
		t.Fatalf("EnabledSources = %v, want %v", cfg.Runner.EnabledSources, wantSources)
	}
	for i, s := range wantSources {
		if cfg.Runner.EnabledSources[i] != s {
			t.Fatalf("EnabledSources[%d] = %q, want %q", i, cfg.Runner.EnabledSources[i], s)
		}
	}
	if cfg.Runner.Proxy != "http://127.0.0.1:7890" {
		t.Errorf("Proxy = %q", cfg.Runner.Proxy)
	}
	if cfg.Runner.UserAgent != "Ghost-Go/1.0" {
		t.Errorf("UserAgent = %q, want Ghost-Go/1.0", cfg.Runner.UserAgent)
	}
	if cfg.Runner.MaxConcurrency != 7 {
		t.Errorf("MaxConcurrency = %d, want 7", cfg.Runner.MaxConcurrency)
	}
	if cfg.Runner.Timeout != 45 {
		t.Errorf("Timeout = %d, want 45", cfg.Runner.Timeout)
	}
}

// Style B（扁平 / Python 兼容）：顶层 enabled map + 顶层引擎条目仍要正常合并。
func TestLoadFromFile_FlatLayout(t *testing.T) {
	p := writeTempConfig(t, `
enabled:
  rdap: true
  ctlog: true
fofa:
  key: "EMAIL+KEY"
proxies:
  https: "http://127.0.0.1:8080"
`)
	cfg, err := LoadFromFile(p)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if !contains(cfg.Runner.EnabledSources, "rdap") || !contains(cfg.Runner.EnabledSources, "ct_log") || contains(cfg.Runner.EnabledSources, "ctlog") {
		t.Fatalf("EnabledSources = %v, want rdap+ct_log", cfg.Runner.EnabledSources)
	}
	if cfg.Engines["fofa"].Key != "EMAIL+KEY" {
		t.Errorf("fofa key = %q", cfg.Engines["fofa"].Key)
	}
	if cfg.Runner.Proxy != "http://127.0.0.1:8080" {
		t.Errorf("Proxy = %q, want flat proxies.https", cfg.Runner.Proxy)
	}
}
