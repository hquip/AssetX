export interface RankEntry {
  userKey: string;
  displayName: string;
  rank: number;
  score: number;
  teamName?: string;
}

export type BoardMode = 'monthly' | 'quarterly' | 'total';
export type SourceRegion = 'domestic' | 'foreign';

export interface CustomSourceConfig {
  parser: 'json' | 'html_table';
  url_template: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body_template?: string;
  // JSON parser options
  items_path?: string;
  rank_field?: string;
  name_field?: string;
  score_field?: string;
  id_field?: string;
  team_field?: string;
  // HTML table parser options (1-based column index)
  rank_col?: number;
  name_col?: number;
  score_col?: number;
  team_col?: number;
  max_items?: number;
}

export interface SrcRankAdapter {
  sourceKey: string;
  name: string;
  region?: SourceRegion;
  vendorKeywords: string[];
  boardMode: BoardMode;
  siteUrl: string;
  defaultIntervalSeconds?: number;
  fetchPeriod(period: string, signal?: AbortSignal): Promise<RankEntry[]>;
}

export interface SrcRankSourceRow {
  source_key: string;
  name: string;
  region: SourceRegion;
  vendor_id: number | null;
  vendor_name?: string | null;
  board_mode: BoardMode;
  site_url: string;
  is_custom: boolean;
  custom_config: CustomSourceConfig | null;
  enabled: boolean;
  interval_seconds: number;
  lookback_months: number;
  min_delta_notify: number;
  max_rank_notify: number;
  last_checked_at: string | null;
  last_ok_at: string | null;
  next_check_at: number;
  failure_streak: number;
  last_error: string;
  snapshot_count?: number;
}

export interface SrcRankEventRow {
  id: number;
  source_key: string;
  source_name?: string;
  region?: SourceRegion;
  vendor_id?: number | null;
  board_period: string;
  user_key: string;
  display_name: string;
  old_rank: number | null;
  new_rank: number;
  old_score: number;
  new_score: number;
  delta_score: number;
  detected_at: string;
  notified_at: string | null;
}

export type ChannelType = 'feishu' | 'wecom' | 'dingtalk' | 'telegram' | 'webhook';

export interface ChannelFilter {
  region?: 'all' | SourceRegion;
  source_keys?: string[];
  min_delta?: number;
  max_rank?: number;
  watch_users?: string[];
}

export interface SrcRankChannelRow {
  id: number;
  name: string;
  channel_type: ChannelType;
  webhook_url: string;
  secret: string;
  enabled: boolean;
  filter: ChannelFilter;
  last_sent_at: string | null;
  last_error: string;
  created_at: string;
  updated_at: string;
}

export interface SrcRankSettings {
  enabled: boolean;
  default_interval_seconds: number;
  daily_digest_enabled: boolean;
  daily_digest_hour: number;
  daily_digest_last_date: string;
  worker_heartbeat: string | null;
  last_error: string;
  updated_at: string;
}
