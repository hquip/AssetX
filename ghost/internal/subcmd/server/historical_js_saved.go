package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
	"github.com/hquip/agent_ai/pkg/core"
)

// A failed final save can leave complete, durable page checkpoints. Restore
// those observations in memory without modifying the run or making requests.
func loadHistoricalSavedResult(run core.ProjectJSRun) (*jscrawl.Result, string, error) {
	var result jscrawl.Result
	if run.Result != "" && json.Unmarshal([]byte(run.Result), &result) == nil {
		return &result, historicalResultChecksum(run.Result), nil
	}
	checkpoints, err := core.ListProjectJSPageCheckpoints(run.ProjectID, run.ID)
	if err != nil {
		return nil, "", err
	}
	digest := sha256.New()
	for _, stored := range checkpoints {
		var checkpoint jscrawl.PageCheckpoint
		if err := json.Unmarshal(stored.Checkpoint, &checkpoint); err != nil {
			return nil, "", err
		}
		page := checkpoint.Page
		if page == nil || !page.Historical || page.Err != "" || page.BodySHA256 == "" {
			continue
		}
		digest.Write(stored.Checkpoint)
		digest.Write([]byte{0})
		copyPage := *page
		copyPage.Matches = append(append([]*jscrawl.Match(nil), page.Matches...), checkpoint.SourceMapMatches...)
		result.Pages = append(result.Pages, &copyPage)
		result.InlineScripts = append(result.InlineScripts, checkpoint.InlineScripts...)
		result.SourceMaps = append(result.SourceMaps, checkpoint.SourceMaps...)
		result.Forms = append(result.Forms, checkpoint.Forms...)
		result.Parameters = append(result.Parameters, checkpoint.Parameters...)
		result.WebSockets = append(result.WebSockets, checkpoint.WebSockets...)
	}
	if len(result.Pages) == 0 {
		return nil, "", fmt.Errorf("no saved historical observations or usable checkpoints")
	}
	jscrawl.FinalizeResult(&result)
	return &result, fmt.Sprintf("checkpoints:%x", digest.Sum(nil)), nil
}
