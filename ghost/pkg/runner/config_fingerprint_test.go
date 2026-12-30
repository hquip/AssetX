package runner

import "testing"

func TestConfigFingerprintSeparatesNetworkAndSourceConfig(t *testing.T) {
	a := &Config{Proxy: "http://proxy-a:8080", NoProxy: "localhost", SourceConfigs: map[string]any{"demo": map[string]any{"key": "one"}}}
	b := &Config{Proxy: "http://proxy-b:8080", NoProxy: "localhost", SourceConfigs: map[string]any{"demo": map[string]any{"key": "one"}}}
	c := &Config{Proxy: "http://proxy-a:8080", NoProxy: "localhost", SourceConfigs: map[string]any{"demo": map[string]any{"key": "two"}}}
	d := &Config{Proxy: "http://proxy-a:8080", NoProxy: "localhost", MaxConcurrency: 8, SourceConfigs: a.SourceConfigs}
	e := &Config{Proxy: "http://proxy-a:8080", NoProxy: "localhost", MaxConcurrency: 16, SourceConfigs: a.SourceConfigs}
	if configFingerprint(a) == configFingerprint(b) || configFingerprint(a) == configFingerprint(c) || configFingerprint(d) == configFingerprint(e) {
		t.Fatal("different network/source configuration reused the same fingerprint")
	}
	key := buildCacheKey("demo", "Example.COM", false, 0, configFingerprint(a))
	if key == "" || key == configFingerprint(a) {
		t.Fatalf("invalid cache key: %q", key)
	}
}
