package jscrawl

import (
	"net/http"
	"net/url"
	"strings"
)

// Expanding project scope never expands the scope of a user's credentials.
// This transport also removes cookies added by the shared jar on new origins.
type credentialOriginTransport struct {
	next http.RoundTripper
	cfg  *Config
}

func (transport *credentialOriginTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	allowed := false
	for _, seed := range transport.cfg.Seeds {
		origin, err := url.Parse(seed)
		if err == nil && strings.EqualFold(origin.Host, request.URL.Host) && origin.Scheme == request.URL.Scheme {
			allowed = true
			break
		}
	}
	if allowed {
		return transport.next.RoundTrip(request)
	}
	copy := request.Clone(request.Context())
	copy.Header = request.Header.Clone()
	copy.Header.Del("Authorization")
	copy.Header.Del("Proxy-Authorization")
	copy.Header.Del("Cookie")
	for name := range transport.cfg.Headers {
		switch strings.ToLower(name) {
		case "accept", "accept-language", "user-agent", "content-type":
		default:
			copy.Header.Del(name)
		}
	}
	copy.Host = ""
	return transport.next.RoundTrip(copy)
}

func (transport *credentialOriginTransport) CloseIdleConnections() {
	if closer, ok := transport.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
