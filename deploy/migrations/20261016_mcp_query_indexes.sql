-- PostgreSQL migration. Run outside a transaction (CREATE INDEX CONCURRENTLY).
-- The production SQL translator uses DESC NULLS LAST; index ordering must match.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_assets_ai_recent_nl ON assets(last_seen DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_assets_ai_vendor_recent_nl ON assets(vendor_id,type,last_seen DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_paths_ai_recent_nl ON asset_paths(last_seen DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_paths_ai_asset_recent_nl ON asset_paths(asset_id,last_seen DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_javascript_ai_key_recent_nl ON asset_javascript(is_key DESC NULLS LAST,key_score DESC NULLS LAST,last_seen DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_facts_ai_recent_nl ON asset_facts(last_seen DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_rule_matches_ai_recent_nl ON hae_rule_matches(observed_at DESC NULLS LAST,id DESC NULLS LAST);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_changes_ai_recent_nl ON asset_changes(detected_at DESC NULLS LAST,id DESC NULLS LAST);
