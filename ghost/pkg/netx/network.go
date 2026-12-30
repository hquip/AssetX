// Package netx contains request-scoped network settings used by collection
// tasks. It deliberately avoids process-wide proxy and DNS mutation.
package netx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"golang.org/x/net/http/httpproxy"
)

type contextKey struct{}

// Config is the network policy for one task.
type Config struct {
	Proxy      string
	NoProxy    string
	DNSServers []string
	DNSOff     bool
}

// WithConfig attaches a private network policy to ctx.
func WithConfig(ctx context.Context, cfg Config) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg.Proxy = strings.TrimSpace(cfg.Proxy)
	cfg.NoProxy = strings.TrimSpace(cfg.NoProxy)
	cfg.DNSServers = normalizeServers(cfg.DNSServers)
	for _, v := range cfg.DNSServers {
		if strings.EqualFold(v, "off") || strings.EqualFold(v, "system") {
			cfg.DNSOff = true
		}
	}
	return context.WithValue(ctx, contextKey{}, cfg)
}

// ConfigFromContext returns the task policy, if any.
func ConfigFromContext(ctx context.Context) (Config, bool) {
	if ctx == nil {
		return Config{}, false
	}
	cfg, ok := ctx.Value(contextKey{}).(Config)
	return cfg, ok
}

// Resolver returns the task resolver or the normal system resolver.
func Resolver(ctx context.Context) *net.Resolver {
	cfg, ok := ConfigFromContext(ctx)
	if !ok || cfg.DNSOff || len(cfg.DNSServers) == 0 {
		return net.DefaultResolver
	}
	servers := append([]string(nil), cfg.DNSServers...)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var last error
			for _, server := range servers {
				n := network
				if !strings.HasPrefix(n, "udp") {
					n = "udp"
				}
				conn, err := d.DialContext(dctx, n, server)
				if err == nil {
					return conn, nil
				}
				last = err
			}
			if last == nil {
				last = fmt.Errorf("no DNS server configured")
			}
			return nil, last
		},
	}
}

// ProxyFunc returns a request-scoped proxy selector. Empty proxy means direct
// connection; it never falls back to process environment variables.
func ProxyFunc(r *http.Request) (*url.URL, error) {
	cfg, ok := ConfigFromContext(r.Context())
	if !ok || cfg.Proxy == "" {
		return nil, nil
	}
	pc := httpproxy.Config{HTTPProxy: cfg.Proxy, HTTPSProxy: cfg.Proxy, NoProxy: cfg.NoProxy}
	return pc.ProxyFunc()(r.URL)
}

// DialContext resolves names with the task resolver before dialing.
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) != nil {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	ips, err := Resolver(ctx).LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range ips {
		conn, dialErr := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		last = dialErr
	}
	if last == nil {
		last = fmt.Errorf("no address for %s", host)
	}
	return nil, last
}

// NewClient creates a req client whose proxy and DNS are selected from the
// request context. Source instances remain independent and can still replace
// the proxy with SetProxyURL for an explicit per-source override.
func NewClient() *req.Client {
	return req.C().SetProxy(ProxyFunc).SetDial(DialContext)
}

func normalizeServers(in []string) []string {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.EqualFold(s, "off") || strings.EqualFold(s, "system") {
			out = append(out, strings.ToLower(s))
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		out = append(out, s)
	}
	return out
}
