package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/hquip/agent_ai/pkg/runner"
)

// JS task duration follows the same zero-unlimited convention as its count
// limits. Cancellation, per-request timeouts and network policy still apply.
func (s *server) jsCrawlNetworkCtx(r *http.Request, seconds int, proxyOverride string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(r.Context())
	if seconds > 0 {
		cancel()
		ctx, cancel = context.WithTimeout(r.Context(), time.Duration(seconds)*time.Second)
	}
	appCfg := s.configSnapshot()
	proxy := strings.TrimSpace(appCfg.Runner.Proxy)
	if override := strings.TrimSpace(proxyOverride); override != "" {
		proxy = override
	}
	policy := &runner.Config{NoProxy: appCfg.Runner.NoProxy}
	runner.NormalizeNetworkPolicy(policy)
	return netx.WithConfig(ctx, netx.Config{Proxy: proxy, NoProxy: policy.NoProxy, DNSServers: appCfg.Runner.DNSServers}), cancel
}
