// HTTP contracts from neouks/veo at f39bb544. Ghost supplies task-scoped HTTP.
package httpclient

import "github.com/hquip/agent_ai/internal/veo/types"

// ResponseAwareClient preserves actual response headers for active rules.
type ResponseAwareClient interface {
	MakeResponse(string, map[string]string) (*types.HTTPResponse, error)
}

type HTTPClientInterface interface {
	MakeRequest(rawURL string) (body string, statusCode int, err error)
}
type HeaderAwareClient interface {
	MakeRequestWithHeaders(rawURL string, headers map[string]string) (body string, statusCode int, err error)
}
