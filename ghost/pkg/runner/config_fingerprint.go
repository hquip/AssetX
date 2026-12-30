package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// configFingerprint includes credentials/configuration in cache identity while
// only the digest is used in the cache key.
func configFingerprint(cfg *Config) string {
	payload := struct {
		Version          int            `json:"version"`
		Proxy            string         `json:"proxy"`
		NoProxy          string         `json:"no_proxy"`
		DNS              []string       `json:"dns_servers"`
		UserAgent        string         `json:"user_agent"`
		MaxConcurrency   int            `json:"max_concurrency"`
		QPS              int            `json:"qps"`
		Timeout          int            `json:"timeout"`
		Active           bool           `json:"active"`
		PerSourceMax     int            `json:"per_source_max"`
		PerSourceTimeout int            `json:"per_source_timeout"`
		EnabledSources   []string       `json:"enabled_sources"`
		Sources          map[string]any `json:"sources"`
		HistoricalRoots  []string       `json:"historical_roots,omitempty"`
	}{3, cfg.Proxy, cfg.NoProxy, cfg.DNSServers, cfg.UserAgent, cfg.MaxConcurrency, cfg.QPS, cfg.Timeout, cfg.Active, cfg.PerSourceMax, cfg.PerSourceTimeout, cfg.EnabledSources, cfg.SourceConfigs, cfg.HistoricalRoots}
	b, _ := json.Marshal(payload)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ConfigFingerprint exposes the stable task configuration identity to
// checkpoint consumers outside the runner package. Credentials remain inside
// the digest and are never returned in clear text.
func ConfigFingerprint(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	return configFingerprint(cfg)
}

func classifySourceError(err error, ctx context.Context) SourceEvent {
	if err == nil {
		return SourceEvent{Status: "success"}
	}
	msg := strings.ToLower(err.Error())
	status, reason, retryable := "upstream_error", "upstream request failed", true
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		status, reason = "timeout", "source timeout"
	case strings.Contains(msg, "429"), strings.Contains(msg, "rate limit"), strings.Contains(msg, "too many requests"):
		status, reason = "rate_limited", "upstream rate limited"
	case strings.Contains(msg, "proxy"), strings.Contains(msg, "socks"):
		status, reason = "proxy_error", "proxy connection failed"
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "dns"):
		status, reason = "dns_error", "DNS resolution failed"
	case ctx != nil && ctx.Err() != nil:
		status, reason = "canceled", ctx.Err().Error()
	}
	return SourceEvent{Status: status, Reason: reason, Retryable: retryable}
}
