package server

import (
	"context"
	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
	"time"
)

// Recovery already owns this child. Wait for that execution instead of
// creating a second crawl or holding the project slot while waiting for it.
func waitReconJSResult(ctx context.Context, run core.ProjectJSRun) (jsIntelExecutionResult, error) {
	for {
		current, err := core.GetProjectJSRunMeta(run.ProjectID, run.ID)
		if err != nil {
			return jsIntelExecutionResult{}, err
		}
		if current.Status != "queued" && current.Status != "running" {
			type reconPage struct {
				URL        string   `json:"url"`
				Status     int      `json:"status"`
				BodySHA256 string   `json:"body_sha256"`
				References []string `json:"references"`
			}
			var projected struct {
				Pages       []*reconPage                    `json:"pages"`
				Discoveries []*jscrawl.ApplicationDiscovery `json:"discoveries"`
			}
			if _, err := core.DecodeProjectJSRunPayload(run.ProjectID, run.ID, &projected); err != nil {
				return jsIntelExecutionResult{}, err
			}
			pages := make([]*jscrawl.Page, 0, len(projected.Pages))
			for _, page := range projected.Pages {
				if page != nil {
					pages = append(pages, &jscrawl.Page{URL: page.URL, Status: page.Status, BodySHA256: page.BodySHA256, References: page.References})
				}
			}
			return jsIntelExecutionResult{Run: current, Result: &jscrawl.Result{Pages: pages, Discoveries: projected.Discoveries}}, nil
		}
		select {
		case <-ctx.Done():
			return jsIntelExecutionResult{}, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
