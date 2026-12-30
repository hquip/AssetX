package source

import (
	"github.com/hquip/agent_ai/pkg/netx"
	"github.com/imroc/req/v3"
)

// NewClient returns a task-aware HTTP client for source implementations.
func NewClient() *req.Client { return netx.NewClient() }
