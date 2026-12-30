package server

import (
	"net/http"

	"github.com/hquip/agent_ai/pkg/active/jscrawl"
)

func (s *server) handleDiscoveryStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var providers []string
	if s.cfg != nil {
		task := s.buildRunnerConfigOpts(nil, 0, false)
		for _, name := range []string{"fofa", "shodan", "hunter"} {
			if s.pivotEngine(name, task) != nil {
				providers = append(providers, name)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"features": []string{"js_environment", "micro_frontend", "openapi_json_yaml", "project_scoped_feedback", "response_classification", "evidence_relations", "fingerprint_reverse_lookup", "dynamic_browser", "dynamic_soft404", "historical_revisit", "client_archive", "multi_round_recon"},
		"browser_ready": jscrawl.DynamicBrowserBinary() != "", "client_formats": []string{"apk", "zip", "wxapkg_unencrypted"}, "watch_default_enabled": false, "recon_round_zero_unlimited": true, "fingerprint_providers_ready": providers,
		"fingerprint_providers_supported": []string{"fofa", "shodan", "hunter"}, "js_zero_limits_unlimited": true, "history_coverage": "all_project_snapshots",
		"historical_js_assetx_delivery": true, "historical_js_asset_type": "other",
		"api_operations_are_metadata": true, "legacy_omitted_flags_enable_requests": false, "ui_defaults_enabled": true,
		"project_scope_uses_exact_roots": true, "credentials_stay_on_seed_origins": true})
}
