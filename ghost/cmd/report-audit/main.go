// Compare report identities in already saved sessions without network access.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/hquip/agent_ai/pkg/core"
)

func main() {
	if err := audit(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func audit() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("saved session ID required")
	}
	id, err := strconv.Atoi(os.Args[1])
	if err != nil {
		return err
	}
	assets, err := core.LoadSession(id)
	if err != nil {
		return err
	}
	before, after := map[string]struct{}{}, map[string]struct{}{}
	beforeRows, afterRows := 0, 0
	for _, asset := range assets {
		if asset.Domain != "" {
			before[asset.Domain] = struct{}{}
			beforeRows++
		}
		if host := core.ReportAssetHostname(asset); host != "" {
			after[host] = struct{}{}
			afterRows++
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"session_id": id, "saved_assets": len(assets), "old_domain_field_names": len(before), "normalized_recorded_hostnames": len(after), "previously_counted_asset_rows": beforeRows, "now_counted_asset_rows": afterRows, "network_requests": 0})
}
